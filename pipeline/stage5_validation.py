"""Stage 5: validate a STIX bundle and write it to disk.

validate_bundle() checks a serialised bundle against the STIX 2.1 JSON schemas
vendored under pipeline/data (pinned to SCHEMA_COMMIT) and against the stix2
library.  The verdict is a ValidationResult: validated, invalid, or unverified
when the schemas are not installed.  validate_and_export() validates the bundle
and writes it; an invalid bundle is written under a name with an _invalid suffix
(export_path()).  install_schemas() copies the vendored schemas into the
stix2-validator package.  Nothing is downloaded.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import stat
import tempfile
from collections.abc import Mapping
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field
from pathlib import Path

import stix2
from stix2validator import ValidationOptions, print_results, validate_string
from stix2validator.errors import ValidationError

# Initialize logging
from api.logging_config import get_logger
from pipeline.stix_ids import process_id

logger = get_logger(__name__)

# The OASIS STIX 2.1 JSON schemas, carried by this repository: the
# stix2-validator 3.3.x wheels ship without them (the git submodule that holds
# them is missing from the wheel).  `schemas/` of
# oasis-open/cti-stix2-json-schemas at one commit (master on 2026-01-19),
# unchanged, with its BSD-3-Clause LICENSE (pipeline/data/stix2_json_schemas/).
# The image installs them into the package at build time (Dockerfile); another
# install gets them at its first Stage 5 run (install_schemas).  Nothing is
# downloaded: Stage 5 used to fetch them from GitHub, and in the read-only
# container it fetched them again on every run without ever installing them
# (ADR-0069, amendment of 2026-10-10).
SCHEMA_COMMIT = "9af1db41b7b86c06324f899649ae83480134f66e"
VENDORED_SCHEMAS = Path(__file__).parent / "data" / "stix2_json_schemas" / "schemas"

# install_schemas() failing is said once per process, not once per bundle.
_missing_reported = False

VALIDATED = "validated"
INVALID = "invalid"
UNVERIFIED = "unverified"

_PROCESS_UUID_ERROR = ": A process object must use UUIDv4 for its id"


def _opencti_process_uuid_errors(bundle_json: str) -> set[str]:
    """ADR-0066: identify just the UUID check for an OpenCTI command-only Process.

    An id is downgraded only when EVERY object of the bundle bearing it is such a
    process: a second object on the same id (another command, or a PID) keeps the
    error, since the id then names more than OpenCTI's object (#974 round 2).
    """
    data = json.loads(bundle_json)
    if not isinstance(data, dict):
        return set()
    objects = data.get("objects", [data])

    def opencti_process(obj: dict) -> bool:
        command = obj.get("command_line")
        if obj.get("type") != "process" or "pid" in obj or not isinstance(command, str):
            return False
        try:
            return obj.get("id") == process_id(command)
        except UnicodeEncodeError:      # a lone surrogate has no id: the error stays
            return False

    all_opencti: dict[str, bool] = {}
    for obj in objects:
        if isinstance(obj, dict) and isinstance(obj.get("id"), str):
            all_opencti[obj["id"]] = all_opencti.get(obj["id"], True) and opencti_process(obj)
    return {obj_id + _PROCESS_UUID_ERROR for obj_id, every in all_opencti.items() if every}


@dataclass
class ValidationResult:
    """What Stage 5 knows about a bundle.

    ``unverified`` means the JSON schemas were missing: only the stix2 library's
    own checks ran.  It used to be reported as ``True``, the same answer as a
    bundle the schemas accepted.  ``warnings`` are the validator's best-practice
    findings (e.g. {202}, a relationship STIX does not suggest for the pair);
    they never make a bundle invalid.
    """
    status: str
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        """The bundle was written under its own name (not ``_invalid``)."""
        return self.status != INVALID


def _schema_dir() -> Path:
    """Return the directory where stix2validator expects its bundled schemas.

    stix2validator looks for JSON schemas in:
        {package_dir}/schemas-{version}/schemas/
    using os.walk() recursively.  The cti-stix2-json-schemas repo has the
    following layout under its schemas/ directory:
        common/      — core, cyber-observable-core, external-reference, …
        observables/ — ipv4-addr, domain-name, file, …
        sdos/        — malware, threat-actor, indicator, …
        sros/        — relationship, sighting
    """
    import stix2validator as _v
    return Path(_v.__file__).parent / "schemas-2.1" / "schemas"


def _has_schemas(d: Path) -> bool:
    """True if `d` holds JSON schemas.  Recursive: they live in subdirectories
    (common/, observables/, sdos/, sros/)."""
    return d.is_dir() and any(d.rglob("*.json"))


def _schemas_installed() -> bool:
    """Return True if stix2-validator's bundled JSON schemas are present."""
    return _has_schemas(_schema_dir())


def install_schemas(dest: Path | None = None) -> bool:
    """Copy the vendored schemas into stix2-validator's package directory.

    Returns True when the schemas are in place afterwards; never raises.  The
    tree is copied next to its destination, then renamed into place: several
    worker subprocesses can run this at once, and none ever reads a
    half-copied directory.  The one whose rename loses finds the winner's
    copy.  Local files only: nothing is downloaded.
    """
    dest = dest or _schema_dir()
    if _has_schemas(dest):
        return True
    staging: Path | None = None
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
        staging = Path(tempfile.mkdtemp(prefix=".schemas-", dir=dest.parent))
        shutil.copytree(VENDORED_SCHEMAS, staging, dirs_exist_ok=True)
        os.replace(staging, dest)    # onto a missing or empty directory only
        staging = None
    except OSError as exc:
        logger.debug(f"Schema install into {dest} failed ({type(exc).__name__}): {exc}")
    finally:
        if staging is not None:
            shutil.rmtree(staging, ignore_errors=True)
    return _has_schemas(dest)


def _objects_not_a_list(bundle_json: str) -> bool:
    """True when the root object has an "objects" that is not a JSON array (#785).
    Malformed or too deeply nested JSON is left to validate_string's verdict."""
    try:
        parsed = json.loads(bundle_json)
    except (ValueError, RecursionError):
        return False
    return isinstance(parsed, dict) and "objects" in parsed and not isinstance(parsed["objects"], list)


# stix2validator 3.3.1's schemas accept two kinds of key in an object's "extensions":
# "^([a-z][a-z0-9]*)+(-[a-z0-9]+)*\\-ext$" and "^extension-definition--<uuid>$", and refuse
# any other (additionalProperties: false).  "([a-z][a-z0-9]*)+" splits a run of letters in
# exponentially many ways, so jsonschema stalls on a long key that ends otherwise (a key of
# 67 letters took the baseline intake fuzzer past its 10 s timeout).  The same verdict is
# given here first, with an equivalent pattern that cannot backtrack: ([a-z][a-z0-9]*)+ and
# [a-z][a-z0-9]* match the same strings.  search() and "$" as jsonschema uses them.
_EXTENSION_NAME_RE = re.compile(r"^[a-z][a-z0-9]*(-[a-z0-9]+)*\-ext$")
_EXTENSION_DEFINITION_RE = re.compile(
    r"^extension-definition--[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$"
)
_SHOWN_KEY_CHARS = 80


def _refused_extension_key(bundle_json: str) -> str | None:
    """The first key of an object's "extensions" the STIX 2.1 schemas refuse, or None.
    Objects are those of the bundle's "objects" and, for observed-data, of its own
    "objects".  Malformed JSON is left to validate_string's verdict."""
    try:
        parsed = json.loads(bundle_json)
    except (ValueError, RecursionError):
        return None
    if not isinstance(parsed, dict) or not isinstance(parsed.get("objects"), list):
        return None
    pending: list[object] = list(parsed["objects"])
    while pending:
        obj = pending.pop()
        if not isinstance(obj, dict):
            continue
        extensions = obj.get("extensions")
        if isinstance(extensions, dict):
            for key in extensions:
                if not (_EXTENSION_NAME_RE.search(key) or _EXTENSION_DEFINITION_RE.search(key)):
                    return key
        inner = obj.get("objects")
        if obj.get("type") == "observed-data" and isinstance(inner, dict):
            pending.extend(inner.values())
    return None


def validate_bundle(bundle_json: str, *, quiet: bool = False) -> ValidationResult:
    """
    Validate a serialized STIX 2.1 bundle.  Writes nothing.

    Returns a `ValidationResult`:
        validated  — the JSON schemas accepted it.
        unverified — the schemas are missing, only the stix2 library checked it
                     (the schema-independent checks — "objects" a list, extension
                     names — still ran and can refuse the bundle, #1219).
        invalid    — the schemas refused it.

    Schema-validation layer vs. stix2-library validation:
        The stix2 library validates every STIX object at *construction* time
        using Pydantic.  The stix2validator JSON-schema layer is a second
        defence that catches edge cases the Pydantic models don't cover (e.g.
        extra required properties from the spec not reflected in the model).
        Both layers run when schemas are present; only stix2 runs when absent.

    `quiet` returns the same verdict without printing it and without logging
    (the missing-schemas error, the warnings count, the errors): a caller that
    reports the verdict itself, such as a baseline inspection (ADR-0090), does
    not want a line per bundle it tries.
    """
    # These two checks need no schema, so they run even when the JSON schemas are
    # missing (#1219): a bundle they refuse is invalid, not unverified.
    # "objects" must be a list (#785).  An empty list is accepted here: validation_json()
    # drops the trusted objects, so it is a legitimate subset; an empty whole
    # bundle is refused by validate_without_trusted().
    if _objects_not_a_list(bundle_json):
        message = 'Bundle "objects" must be a list of STIX objects.'
        if not quiet:
            logger.error(f"[Stage 5] {message}")
        return ValidationResult(INVALID, [message])
    refused = _refused_extension_key(bundle_json)
    if refused is not None:
        shown = refused if len(refused) <= _SHOWN_KEY_CHARS else refused[:_SHOWN_KEY_CHARS] + "…"
        message = (f"extensions: {shown!r} is not an extension name: STIX 2.1 names one "
                   '"<name>-ext" or "extension-definition--<uuid>".')
        if not quiet:
            logger.error(f"[Stage 5] {message}")
        return ValidationResult(INVALID, [message])

    if not _schemas_installed() and not install_schemas():
        # Only where the package directory is read-only and lacks them: an image
        # built without the Dockerfile's install step.
        global _missing_reported
        if not _missing_reported and not quiet:
            _missing_reported = True
            logger.error(
                f"STIX JSON schemas missing from {_schema_dir()} and not installable "
                f"from {VENDORED_SCHEMAS}: bundles are 'unverified', checked by the "
                "stix2 library only.  The Dockerfile installs them at build time: "
                "rebuild the image."
            )
        return ValidationResult(UNVERIFIED)

    # ── Full JSON-schema validation ───────────────────────────────────────────
    options = ValidationOptions(version="2.1")
    # Input that is not a STIX object at all is a verdict, not an exception (#500):
    # empty or malformed JSON raises ValueError, an object without id/type raises
    # ValidationError, and a JSON list comes back as a list of results.  A null
    # or non-object entry in "objects" raises TypeError (#783).
    try:
        results = validate_string(bundle_json, options=options)
    except (ValueError, ValidationError, TypeError) as exc:
        if not quiet:
            logger.error(f"[Stage 5] Input is not a STIX bundle: {exc}")
        return ValidationResult(INVALID, [str(exc)])
    except RecursionError as exc:
        # JSON nested past the recursion limit in the stix2validator decoder (#613).
        message = f"the bundle is nested too deeply to be read: {exc}"
        if not quiet:
            logger.error(f"[Stage 5] {message}")
        return ValidationResult(INVALID, [message])
    if isinstance(results, list):
        message = "Root STIX document must be an object, not a list."
        if not quiet:
            logger.error(f"[Stage 5] {message}")
        return ValidationResult(INVALID, [message])
    found = getattr(results, "object_results", None) or [results]
    errors = [str(e) for r in found for e in (r.errors or [])]
    warnings = [str(w) for r in found for w in (r.warnings or [])]
    compatible_errors = set()
    if any(error.endswith(_PROCESS_UUID_ERROR) for error in errors):
        compatible_errors = _opencti_process_uuid_errors(bundle_json).intersection(errors)
        errors = [error for error in errors if error not in compatible_errors]
        warnings.extend(f"{error} (OpenCTI standard ID, ADR-0066)" for error in sorted(compatible_errors))
    if warnings and not quiet:
        logger.info(f"[Stage 5] {len(warnings)} best-practice warning(s), e.g. {warnings[0]}")

    if not results.is_valid and (errors or not compatible_errors):
        if not quiet:
            logger.error("STIX 2.1 validation errors detected:")
            print_results(results)
        return ValidationResult(INVALID, errors, warnings)

    return ValidationResult(VALIDATED, errors, warnings)


def validate_without_trusted(bundle_json: str, trusted: AbstractSet[str]) -> ValidationResult:
    """`validate_bundle` on `bundle_json` without the objects of `trusted`
    (`validation_json`).  A bundle with no object at all is INVALID (#785); the
    empty list `validate_bundle` accepts is the subset left once every object
    was trusted, which is why the whole bundle is checked here, before the
    filter."""
    from pipeline.baseline_stix import validation_json

    try:
        whole = json.loads(bundle_json)
    except (ValueError, RecursionError):
        whole = None   # validate_bundle gives the verdict on the text
    if isinstance(whole, dict) and not whole.get("objects"):   # stix2 omits an empty list
        message = "Bundle has no object: the schema requires at least one."
        logger.error(f"[Stage 5] {message}")
        return ValidationResult(INVALID, [message])
    return validate_bundle(validation_json(bundle_json, trusted))


def export_path(output_path: str, result: ValidationResult) -> str:
    """Where a bundle with this verdict is written: `output_path`, or the same
    path with an _invalid suffix when the schemas refused it."""
    if result.status != INVALID:
        return output_path
    p = Path(output_path)
    return str(p.with_stem(p.stem + "_invalid"))


def export_bundle(bundle_json: str, output_path: str, result: ValidationResult) -> str:
    """Write a serialized bundle to `export_path(output_path, result)`.
    Returns the path written."""
    tmp, path = stage_export(bundle_json, output_path, result)
    try:
        os.replace(tmp, path)
    except BaseException:  # also KeyboardInterrupt and SystemExit: never leave the staged file (#1050)
        Path(tmp).unlink(missing_ok=True)
        raise
    return path


EXPORT_TMP_PREFIX = ".ctiparsor-export-"
EXPORT_TMP_SUFFIX = ".tmp"
EXPORT_TMP_HEX_BYTES = 8
EXPORT_TMP_RE = re.compile(
    rf"^{re.escape(EXPORT_TMP_PREFIX)}[0-9a-f]{{{EXPORT_TMP_HEX_BYTES * 2}}}{re.escape(EXPORT_TMP_SUFFIX)}\Z"
)


def _stage_tmp(parent: Path) -> str:
    """Create an empty temp file in `parent` and return its path.  The name is
    short and fixed-length (`.ctiparsor-export-<16 hex>.tmp`), independent of any
    final file name.  It is created 0600, owner-only, before the first byte is
    written: a bundle can carry TLP:AMBER content, and the API serves it from the
    database, never from this file.  On a name collision a new random name is
    tried, at most 5 times."""
    for _ in range(5):
        path = parent / f"{EXPORT_TMP_PREFIX}{secrets.token_hex(EXPORT_TMP_HEX_BYTES)}{EXPORT_TMP_SUFFIX}"
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            continue
        os.close(fd)
        return str(path)
    raise FileExistsError(f"no unique export temp name in {parent} after 5 attempts")


def stage_export(bundle_json: str, output_path: str, result: ValidationResult) -> tuple[str, str]:
    """Write the bundle to a short, fixed-length temp file in the final file's
    directory and return `(tmp, final)`.  The temp name is
    `.ctiparsor-export-<16 hex>.tmp` — independent of the final name, so a final
    name near NAME_MAX (which `export_bundle` writes) is still stageable — and the
    file retains the regular target's rwx permissions, or is 0600 for a new
    export. The caller renames the temp file into place (`os.replace`)
    when it publishes; the content is written here, before any database
    transaction, so the write does not hold the job's row.  On any failure the
    temp file is removed and the error re-raised, so nothing is left behind.
    `final` is `export_path(output_path, result)`."""
    final = export_path(output_path, result)
    parent = Path(final).parent
    parent.mkdir(parents=True, exist_ok=True)
    try:
        target = Path(final).lstat()
    except FileNotFoundError:
        target = None
    mode = target.st_mode & 0o777 if target and stat.S_ISREG(target.st_mode) else None
    tmp = _stage_tmp(parent)
    try:
        _write_file(bundle_json, tmp)
        if mode is not None:
            os.chmod(tmp, mode)
    except BaseException:  # also KeyboardInterrupt and SystemExit: never leave the staged file (#1050)
        Path(tmp).unlink(missing_ok=True)
        raise
    return tmp, final


def validate_and_export(bundle: stix2.Bundle, output_path: str, *,
                        verbatim: Mapping[str, dict] | None = None,
                        trusted: AbstractSet[str] = frozenset()) -> ValidationResult:
    """
    Validate the STIX 2.1 bundle and write it to disk.

    Args:
        bundle: STIX bundle to validate.
        output_path: destination file path.
        verbatim: the baseline's objects written as given, by id (ADR-0090
            lot 4); None = the bundle as stix2 serializes it.
        trusted: the verbatim ids validated at intake by the worker.  Stage 5
            checks the bundle without them: the baseline's received objects are
            not validated again, so Stage 5 checks only what CTIParsor built or
            re-issued.  The exported file keeps every object.

    Returns a `ValidationResult` (see `validate_bundle`):
        validated  — file written at output_path.
        unverified — file written at output_path.
        invalid    — file written with _invalid suffix.
    """
    # Imported here: pipeline.baseline_stix imports this module.
    from pipeline.baseline_stix import serialize_bundle

    bundle_json = serialize_bundle(bundle, verbatim)
    result = validate_without_trusted(bundle_json, trusted)
    export_bundle(bundle_json, output_path, result)
    return result


def _write_file(content: str, output_path: str) -> None:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())
    logger.info(f"File written: {output_path}")


def print_bundle_summary(bundle: stix2.Bundle) -> None:
    """Print a readable summary of the generated bundle."""
    type_counts: dict[str, int] = {}
    for obj in bundle.objects:
        t = obj.get("type", "unknown")
        type_counts[t] = type_counts.get(t, 0) + 1

    logger.info("--- STIX Bundle Summary ---")
    for stix_type, count in sorted(type_counts.items()):
        logger.info(f"  {stix_type:<30} {count}")
    logger.info(f"  {'TOTAL':<30} {sum(type_counts.values())}")
    logger.info("-----------------------------")
