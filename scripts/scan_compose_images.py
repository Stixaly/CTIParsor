"""Discover and verify vulnerability scans for Compose and test-bench images.

This script parses CTIParsor's Compose files without starting any container or
service, validates that every third-party image is pinned by SHA-256 digest and
comes from an allowed registry, deduplicates shared digests across profiles
and files, assigns stable SARIF categories independent of tag/digest, checks
that ``.grype.yaml`` stays strictly scoped to CTIParsor's own API/worker
images, and verifies Grype SARIF outputs so failed scans are never mistaken
for clean (zero-finding) results.

``.grype.yaml`` applies ONLY to CTIParsor's own built API and worker images
(``container-image`` and ``container-image-worker``). The Compose scan workflow
passes an isolated empty config (``ignore: []``) so those exceptions never
suppress findings in third-party images.

Usage:
    python scripts/scan_compose_images.py inventory --check-grype-config .grype.yaml
    python scripts/scan_compose_images.py verify-sarif \
        --image postgres:18-alpine@sha256:... \
        --category compose-production-postgres \
        --scope production \
        --outcome success \
        --sarif /path/to/results.sarif
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

Scope = Literal["production", "test"]
ScanStatus = Literal["clean", "findings", "failed"]

ALLOWED_REGISTRIES: frozenset[str] = frozenset({"docker.io", "ghcr.io"})
RESERVED_CATEGORIES: frozenset[str] = frozenset({"container-image", "container-image-worker"})
TARGET_PLATFORM = "linux/amd64"
DEV_PROFILES: frozenset[str] = frozenset({"dev"})

# Keep the upstream repository as the stable category even for a patched build.
PATCHED_REPOSITORIES = {
    "postgres": "postgres", "proxy": "nginx", "ollama": "ollama/ollama",
    "prometheus": "prom/prometheus", "grafana": "grafana/grafana",
}
# These stages supply files to the final images and are never deployed separately.
BUILD_REPOSITORIES = {"prombuild": "golang", "grafanaplugins": "grafana/grafana"}
PATCHED_SERVICES = {
    "postgres": "postgres", "backup": "postgres", "backup-init": "postgres",
    "proxy": "proxy", "ollama": "ollama", "ollama-init": "ollama", "prometheus": "prometheus", "grafana": "grafana",
}

# (compose relative path, fixed profile if file is a dedicated test bench, default scope)
COMPOSE_SOURCES: tuple[tuple[str, str | None, Scope], ...] = (
    ("compose.yaml", None, "production"),
    ("docker/oidc-test/compose.yaml", "oidc-test", "test"),
    ("docker/opencti-test/compose.yaml", "opencti-test", "test"),
)

_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_SLUG_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")
_DOCKER_HUB_ALIASES: dict[str, str] = {
    "index.docker.io": "docker.io",
    "registry-1.docker.io": "docker.io",
    "docker.io": "docker.io",
}


class InventoryError(ValueError):
    """Raised when a Compose image entry or inventory invariant is invalid."""


@dataclass(frozen=True)
class ParsedImage:
    """Validated, digest-pinned container image reference."""

    image: str
    registry: str
    repository: str
    tag: str
    digest: str


@dataclass(frozen=True)
class ImageTarget:
    """One deduplicated third-party image target for Grype scanning."""

    image: str
    digest: str
    registry: str
    repository: str
    tag: str
    scope: Scope
    category: str
    profiles: tuple[str, ...]
    services: tuple[str, ...]
    sources: tuple[str, ...]
    build_target: str
    scan_image: str

    def to_matrix_entry(self) -> dict[str, Any]:
        """Serialize as a compact GitHub Actions matrix object."""
        return {
            "image": self.image,
            "build_target": self.build_target,
            "scan_image": self.scan_image,
            "digest": self.digest,
            "registry": self.registry,
            "repository": self.repository,
            "tag": self.tag,
            "scope": self.scope,
            "category": self.category,
            "profiles": list(self.profiles),
            "services": list(self.services),
            "sources": list(self.sources),
        }


@dataclass(frozen=True)
class SarifVerification:
    """Result of verifying a single Grype scan outcome and SARIF file."""

    status: ScanStatus
    upload: bool
    finding_count: int
    reason: str
    image: str
    category: str
    scope: str


def _normalize_registry(raw_registry: str) -> str:
    lowered = raw_registry.lower()
    return _DOCKER_HUB_ALIASES.get(lowered, lowered)


def parse_pinned_image(ref: str) -> ParsedImage:
    """Parse and validate a digest-pinned image reference from an allowed registry."""
    cleaned = ref.strip()
    if not cleaned:
        raise InventoryError("Empty image reference.")
    if "@" not in cleaned:
        raise InventoryError(f"Image is not pinned by digest: {cleaned!r}")
    name_and_tag, digest = cleaned.rsplit("@", 1)
    if not _DIGEST_RE.match(digest):
        raise InventoryError(f"Invalid SHA-256 digest in image reference: {cleaned!r}")

    last_slash = name_and_tag.rfind("/")
    last_colon = name_and_tag.rfind(":")
    if last_colon <= last_slash:
        raise InventoryError(f"Image reference must include an explicit tag and digest: {cleaned!r}")
    name = name_and_tag[:last_colon]
    tag = name_and_tag[last_colon + 1 :]
    if not name or not tag:
        raise InventoryError(f"Malformed image name or tag in reference: {cleaned!r}")

    if "/" in name:
        first, rest = name.split("/", 1)
        if "." in first or ":" in first or first == "localhost":
            registry = _normalize_registry(first)
            repo_path = rest
        else:
            registry = "docker.io"
            repo_path = name
    else:
        registry = "docker.io"
        repo_path = name

    if registry not in ALLOWED_REGISTRIES:
        allowed = ", ".join(sorted(ALLOWED_REGISTRIES))
        raise InventoryError(
            f"Image {cleaned!r} uses disallowed registry {registry!r} (allowed: {allowed})"
        )

    if registry == "docker.io" and repo_path.startswith("library/"):
        repo_path = repo_path.removeprefix("library/")

    if not repo_path:
        raise InventoryError(f"Missing repository path in image reference: {cleaned!r}")

    return ParsedImage(
        image=cleaned,
        registry=registry,
        repository=repo_path,
        tag=tag,
        digest=digest,
    )


def make_category(scope: Scope, registry: str, repository: str) -> str:
    """Build a stable Code scanning category independent of tag and digest."""
    raw = repository if registry == "docker.io" else f"{registry}-{repository}"
    slug = _SLUG_NON_ALNUM_RE.sub("-", raw.lower()).strip("-")
    if not slug:
        raise InventoryError(f"Could not derive category slug from {registry}/{repository}")
    category = f"compose-{scope}-{slug}"
    if category in RESERVED_CATEGORIES:
        raise InventoryError(f"Category {category!r} collides with a reserved CI category")
    return category


def _load_compose_services(compose_path: Path) -> dict[str, dict[str, Any]]:
    import yaml

    try:
        data = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise InventoryError(f"Failed to parse Compose file {compose_path}: {exc}") from exc
    if not isinstance(data, dict):
        raise InventoryError(f"Compose file {compose_path} must contain a top-level mapping")
    services = data.get("services")
    if not isinstance(services, dict):
        raise InventoryError(f"Compose file {compose_path} is missing a 'services' mapping")
    result: dict[str, dict[str, Any]] = {}
    for name, cfg in services.items():
        if not isinstance(name, str) or not isinstance(cfg, dict):
            raise InventoryError(f"Invalid service definition {name!r} in {compose_path}")
        result[name] = cfg
    return result


def _service_profiles(cfg: dict[str, Any], fixed_profile: str | None) -> tuple[str, ...]:
    if fixed_profile is not None:
        return (fixed_profile,)
    raw_profiles = cfg.get("profiles")
    if not raw_profiles:
        return ("default",)
    if not isinstance(raw_profiles, list) or not all(isinstance(p, str) and p.strip() for p in raw_profiles):
        raise InventoryError(f"Invalid profiles list: {raw_profiles!r}")
    return tuple(sorted({p.strip() for p in raw_profiles}))


def _classify_scope(default_scope: Scope, profiles: tuple[str, ...]) -> Scope:
    if default_scope == "production" and profiles and set(profiles).issubset(DEV_PROFILES):
        return "test"
    return default_scope


def _patched_bases(repo_root: Path) -> dict[str, ParsedImage]:
    """Validate every digest-pinned stage and return only the deployed bases."""
    repositories = PATCHED_REPOSITORIES | BUILD_REPOSITORIES
    path = repo_root / "docker/patched/Dockerfile"
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise InventoryError(f"Cannot read {path}: {exc}") from exc

    bases: dict[str, ParsedImage] = {}
    for line in lines:
        if not re.match(r"^\s*FROM\b", line, re.IGNORECASE):
            continue
        match = re.fullmatch(r"FROM (\S+) AS ([a-z]+)", line.strip())
        if not match:
            raise InventoryError(f"Invalid patched image stage: {line!r}")
        ref, stage = match.groups()
        if stage not in repositories or stage in bases:
            raise InventoryError(f"Unexpected or duplicate patched stage: {stage!r}")
        base = parse_pinned_image(ref)
        if (base.registry != "docker.io" or base.repository != repositories[stage]
                or not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}", base.tag)):
            raise InventoryError(f"Unexpected base for patched stage {stage}: {ref!r}")
        bases[stage] = base
    if missing := repositories.keys() - bases.keys():
        raise InventoryError(f"Missing patched stages: {sorted(missing)}")
    plugins = bases["grafanaplugins"]
    runtime = bases["grafana"]
    if (not re.fullmatch(r"\d+\.\d+\.\d+-distroless", plugins.tag)
            or runtime.tag != plugins.tag + "-slim" or runtime.digest == plugins.digest):
        raise InventoryError("Grafana needs matching distroless and distroless-slim releases")
    if not re.fullmatch(r"\d+\.\d+\.\d+-bookworm", bases["prombuild"].tag):
        raise InventoryError("Expected a versioned Go builder on bookworm")
    return {stage: bases[stage] for stage in PATCHED_REPOSITORIES}


def discover_compose_images(
    repo_root: Path,
    scope: str = "all",
    sources: tuple[tuple[str, str | None, Scope], ...] = COMPOSE_SOURCES,
) -> list[ImageTarget]:
    """Discover, validate, and deduplicate third-party Compose images."""
    if scope not in {"all", "production", "test"}:
        raise InventoryError(f"Invalid scope filter: {scope!r} (expected all, production, or test)")

    # Keyed by digest so identical images shared across services/profiles/files scan once.
    grouped: dict[str, dict[str, Any]] = {}

    for rel_path, fixed_profile, default_scope in sources:
        compose_path = repo_root / rel_path
        services = _load_compose_services(compose_path)
        bases = _patched_bases(repo_root) if rel_path == "compose.yaml" else {}
        if bases and (missing := PATCHED_SERVICES.keys() - services.keys()):
            raise InventoryError(f"Missing patched services: {sorted(missing)}")
        for service_name, cfg in sorted(services.items()):
            # CTIParsor's own builds are covered by ci.yml.
            if bases and service_name in {"app", "worker", "bootstrap", "dev"} and "build" in cfg:
                continue
            image_ref = cfg.get("image")
            if not isinstance(image_ref, str):
                raise InventoryError(f"Missing image for {rel_path}:{service_name}")
            build_target = PATCHED_SERVICES.get(service_name, "") if bases else ""
            if build_target:
                if cfg.get("build") != {"context": "./docker/patched", "target": build_target}:
                    raise InventoryError(f"Unexpected build for patched service {service_name}")
                parsed = bases[build_target]
                name = parsed.repository.split("/")[-1]
                if cfg.get("pull_policy") != "never" or not re.fullmatch(
                    rf"localhost/ctiparsor-{name}:[0-9][0-9a-z.-]*", image_ref
                ):
                    raise InventoryError(f"Expected local patched image for {service_name}")
                scan_image = f"docker:{image_ref}"
            else:
                if "build" in cfg:
                    raise InventoryError(f"Unexpected build for {rel_path}:{service_name}")
                parsed = parse_pinned_image(image_ref)
                scan_image = f"registry:{parsed.image}"
            profiles = _service_profiles(cfg, fixed_profile)
            service_scope = _classify_scope(default_scope, profiles)
            service_id = f"{rel_path}:{service_name}"

            entry = grouped.get(parsed.digest)
            if entry is None:
                grouped[parsed.digest] = {
                    "parsed": parsed,
                    "scan_image": scan_image,
                    "build_target": build_target,
                    "scope": service_scope,
                    "profiles": set(profiles),
                    "services": {service_id},
                    "sources": {rel_path},
                }
            else:
                if (build_target or entry["build_target"]) and scan_image != entry["scan_image"]:
                    raise InventoryError(f"Conflicting builds for digest {parsed.digest}")
                # Escalate to production if a digest is shared between production and test.
                if service_scope == "production":
                    entry["scope"] = "production"
                entry["profiles"].update(profiles)
                entry["services"].add(service_id)
                entry["sources"].add(rel_path)

    full_inventory: list[ImageTarget] = []
    seen_categories: dict[str, str] = {}

    for digest, entry in grouped.items():
        parsed = entry["parsed"]
        target_scope: Scope = entry["scope"]
        category = make_category(target_scope, parsed.registry, parsed.repository)
        existing_digest = seen_categories.get(category)
        if existing_digest is not None and existing_digest != digest:
            raise InventoryError(
                f"Category collision for {category!r}: digests {existing_digest} and {digest}"
            )
        seen_categories[category] = digest

        full_inventory.append(
            ImageTarget(
                image=parsed.image,
                build_target=entry["build_target"],
                scan_image=entry["scan_image"],
                digest=digest,
                registry=parsed.registry,
                repository=parsed.repository,
                tag=parsed.tag,
                scope=target_scope,
                category=category,
                profiles=tuple(sorted(entry["profiles"])),
                services=tuple(sorted(entry["services"])),
                sources=tuple(sorted(entry["sources"])),
            )
        )

    if not full_inventory:
        raise InventoryError("No third-party Compose images discovered")

    full_inventory.sort(key=lambda t: (0 if t.scope == "production" else 1, t.category, t.digest))
    if scope == "all":
        return full_inventory
    return [target for target in full_inventory if target.scope == scope]


def check_grype_config_scope(grype_config_path: Path) -> list[str]:
    """Verify every ignore rule in ``.grype.yaml`` is strictly version-pinned and reasoned.

    ``.grype.yaml`` is scoped exclusively to CTIParsor's own built API and worker
    images. Third-party Compose scans never pass this file to Grype.
    """
    errors: list[str] = []
    import yaml

    try:
        raw = yaml.safe_load(grype_config_path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        return [f"Unable to read Grype config {grype_config_path}: {exc}"]

    if not isinstance(raw, dict):
        return [f"Grype config {grype_config_path} must be a YAML mapping"]

    ignores = raw.get("ignore")
    if not isinstance(ignores, list):
        return [f"Grype config {grype_config_path} must define 'ignore' as a list"]

    for idx, rule in enumerate(ignores):
        if not isinstance(rule, dict):
            errors.append(f"ignore[{idx}] must be a mapping")
            continue
        vuln = rule.get("vulnerability")
        if not isinstance(vuln, str) or not vuln.strip() or vuln.strip() == "*":
            errors.append(f"ignore[{idx}] must name a specific 'vulnerability'")
        reason = rule.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            errors.append(f"ignore[{idx}] must include a non-empty 'reason'")
        pkg = rule.get("package")
        if not isinstance(pkg, dict):
            errors.append(f"ignore[{idx}] must scope the rule with a 'package' mapping")
            continue
        for field_name in ("name", "version", "type"):
            val = pkg.get(field_name)
            if not isinstance(val, str) or not val.strip() or val.strip() == "*":
                errors.append(f"ignore[{idx}].package.{field_name} must be a non-empty exact value")
    return errors


def _tag_sarif_rules(run: dict[str, Any], scope: str) -> None:
    """Tag each Grype rule without changing the tool, rule IDs or result fingerprints."""
    rules = run["tool"]["driver"].get("rules", [])
    if not isinstance(rules, list):
        raise ValueError("invalid Grype rules list")
    ids: set[str] = set()
    for rule in rules:
        rule_id = rule.get("id") if isinstance(rule, dict) else None
        if not isinstance(rule_id, str) or not rule_id.strip():
            raise ValueError("missing Grype rule ID")
        ids.add(rule_id)
        properties = rule.setdefault("properties", {})
        if not isinstance(properties, dict):
            raise ValueError("invalid Grype rule properties")
        tags = properties.get("tags", [])
        if not isinstance(tags, list) or not all(isinstance(tag, str) for tag in tags):
            raise ValueError("invalid Grype rule tags")
        # GitHub displays only the first few tags. Keep the scope first.
        properties["tags"] = [
            f"ctiparsor-{scope}",
            *(tag for tag in tags if tag not in {"ctiparsor-production", "ctiparsor-test"}),
        ]

    for result in run["results"]:
        rule_id = result.get("ruleId") if isinstance(result, dict) else None
        if not isinstance(rule_id, str) or rule_id not in ids:
            raise ValueError("result has no matching Grype rule")


def verify_sarif_result(
    sarif_path: Path | None,
    scan_outcome: str,
    image: str,
    category: str,
    scope: str,
    *,
    scoped_sarif: Path | None = None,
) -> SarifVerification:
    """Strictly distinguish a failed scan from a valid scan with 0 or N findings."""
    if scan_outcome != "success":
        return SarifVerification(
            status="failed",
            upload=False,
            finding_count=0,
            reason=f"Grype step outcome was {scan_outcome!r} (expected 'success')",
            image=image,
            category=category,
            scope=scope,
        )

    if sarif_path is None or not sarif_path.is_file():
        return SarifVerification(
            status="failed",
            upload=False,
            finding_count=0,
            reason="SARIF output file is missing",
            image=image,
            category=category,
            scope=scope,
        )

    try:
        size = sarif_path.stat().st_size
    except OSError as exc:
        return SarifVerification(
            status="failed",
            upload=False,
            finding_count=0,
            reason=f"Could not stat SARIF file: {exc}",
            image=image,
            category=category,
            scope=scope,
        )

    if size == 0:
        return SarifVerification(
            status="failed",
            upload=False,
            finding_count=0,
            reason="SARIF output file is empty",
            image=image,
            category=category,
            scope=scope,
        )

    try:
        payload = json.loads(sarif_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return SarifVerification(
            status="failed",
            upload=False,
            finding_count=0,
            reason=f"SARIF output is not valid JSON: {exc}",
            image=image,
            category=category,
            scope=scope,
        )

    if not isinstance(payload, dict):
        return SarifVerification(
            status="failed",
            upload=False,
            finding_count=0,
            reason="SARIF root must be a JSON object",
            image=image,
            category=category,
            scope=scope,
        )

    runs = payload.get("runs")
    if not isinstance(runs, list) or not runs:
        return SarifVerification(
            status="failed",
            upload=False,
            finding_count=0,
            reason="SARIF report has no runs",
            image=image,
            category=category,
            scope=scope,
        )

    total_findings = 0
    for idx, run in enumerate(runs):
        if not isinstance(run, dict):
            return SarifVerification(
                status="failed",
                upload=False,
                finding_count=0,
                reason=f"SARIF run[{idx}] is not a JSON object",
                image=image,
                category=category,
                scope=scope,
            )

        tool = run.get("tool")
        driver = tool.get("driver") if isinstance(tool, dict) else None
        driver_name = driver.get("name") if isinstance(driver, dict) else None
        if not isinstance(driver_name, str) or "grype" not in driver_name.lower():
            return SarifVerification(
                status="failed",
                upload=False,
                finding_count=0,
                reason=f"SARIF run[{idx}] tool driver is not Grype: {driver_name!r}",
                image=image,
                category=category,
                scope=scope,
            )

        invocations = run.get("invocations", [])
        if not isinstance(invocations, list):
            return SarifVerification(
                status="failed",
                upload=False,
                finding_count=0,
                reason=f"SARIF run[{idx}] has invalid invocations field",
                image=image,
                category=category,
                scope=scope,
            )
        for inv_idx, inv in enumerate(invocations):
            if isinstance(inv, dict) and inv.get("executionSuccessful") is False:
                return SarifVerification(
                    status="failed",
                    upload=False,
                    finding_count=0,
                    reason=f"SARIF run[{idx}].invocations[{inv_idx}] reported executionSuccessful=false",
                    image=image,
                    category=category,
                    scope=scope,
                )

        results = run.get("results")
        if not isinstance(results, list):
            return SarifVerification(
                status="failed",
                upload=False,
                finding_count=0,
                reason=f"SARIF run[{idx}] is missing a 'results' list",
                image=image,
                category=category,
                scope=scope,
            )
        total_findings += len(results)

    if scoped_sarif is not None:
        try:
            if scope not in {"production", "test"}:
                raise ValueError("invalid scan scope")
            for run in runs:
                _tag_sarif_rules(run, scope)
            # Never overwrite the original report or upload a stale file.
            with scoped_sarif.open("x", encoding="utf-8") as fh:
                json.dump(payload, fh)
        except (ValueError, OSError) as exc:
            return SarifVerification(
                status="failed",
                upload=False,
                finding_count=0,
                reason=f"Cannot prepare scoped SARIF: {exc}",
                image=image,
                category=category,
                scope=scope,
            )

    if total_findings == 0:
        return SarifVerification(
            status="clean",
            upload=True,
            finding_count=0,
            reason="Valid Grype SARIF with 0 fixable findings",
            image=image,
            category=category,
            scope=scope,
        )

    return SarifVerification(
        status="findings",
        upload=True,
        finding_count=total_findings,
        reason=f"Valid Grype SARIF with {total_findings} fixable finding(s)",
        image=image,
        category=category,
        scope=scope,
    )


def _write_github_output(path: Path, pairs: list[tuple[str, str]]) -> None:
    lines: list[str] = []
    for key, value in pairs:
        if "\n" in value or "\r" in value:
            raise ValueError(f"Output value for {key!r} must be single-line")
        lines.append(f"{key}={value}")
    with path.open("a", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")


def _append_summary(path: Path, content: str) -> None:
    with path.open("a", encoding="utf-8") as fh:
        fh.write(content)


def _format_inventory_markdown(targets: list[ImageTarget], grype_checked: bool) -> str:
    lines = [
        "## Compose & test-bench image scan inventory",
        "",
        f"Target platform: `{TARGET_PLATFORM}` — **{len(targets)}** unique digest(s) scheduled.",
        "",
        "| Scope | Category | Profiles | Services | Upstream image | Scan target |",
        "|---|---|---|---|---|---|",
    ]
    for target in targets:
        profiles = ", ".join(f"`{p}`" for p in target.profiles)
        services = ", ".join(f"`{s}`" for s in target.services)
        lines.append(
            f"| `{target.scope}` | `{target.category}` | {profiles} | {services} | "
            f"`{target.image}` | `{target.scan_image}` |"
        )
    lines.append("")
    if grype_checked:
        lines.append(
            "`.grype.yaml` scope check passed: all ignore rules are exact-version and apply "
            "only to CTIParsor's own API/worker images (excluded from these third-party scans)."
        )
        lines.append("")
    return "\n".join(lines)


def _cmd_inventory(args: argparse.Namespace) -> int:
    try:
        if args.check_grype_config is not None:
            grype_errors = check_grype_config_scope(Path(args.check_grype_config))
            if grype_errors:
                for err in grype_errors:
                    print(f"ERROR (.grype.yaml): {err}", file=sys.stderr)
                return 1
        targets = discover_compose_images(Path(args.repo_root), scope=args.scope)
    except InventoryError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    matrix_json = json.dumps([t.to_matrix_entry() for t in targets], separators=(",", ":"))
    if args.matrix_out is not None:
        _write_github_output(
            Path(args.matrix_out),
            [
                ("matrix", matrix_json),
                ("count", str(len(targets))),
            ],
        )
    else:
        print(matrix_json)

    if args.summary_out is not None:
        _append_summary(
            Path(args.summary_out),
            _format_inventory_markdown(targets, grype_checked=args.check_grype_config is not None),
        )
    return 0


def _cmd_verify_sarif(args: argparse.Namespace) -> int:
    sarif_path = Path(args.sarif) if args.sarif else None
    result = verify_sarif_result(
        sarif_path=sarif_path,
        scan_outcome=args.outcome,
        image=args.image,
        category=args.category,
        scope=args.scope,
        scoped_sarif=args.scoped_sarif,
    )

    if args.out is not None:
        _write_github_output(
            Path(args.out),
            [
                ("status", result.status),
                ("upload", "true" if result.upload else "false"),
                ("findings", str(result.finding_count)),
            ],
        )

    if args.summary_out is not None:
        label = {
            "clean": "CLEAN (0 fixable findings)",
            "findings": f"FINDINGS ({result.finding_count} fixable finding(s), uploaded for triage)",
            "failed": "FAILED (not uploaded; not reported as zero findings)",
        }[result.status]
        _append_summary(
            Path(args.summary_out),
            (
                f"### Image scan result: `{result.category}`\n\n"
                f"- Scope: `{result.scope}`\n"
                f"- Image: `{result.image}`\n"
                f"- Status: **{label}**\n"
                f"- Detail: {result.reason}\n\n"
            ),
        )

    if result.status == "failed":
        print(f"ERROR [{result.category}]: {result.reason}", file=sys.stderr)
        return 1

    print(f"OK [{result.category}] status={result.status} findings={result.finding_count}: {result.reason}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    inv = subparsers.add_parser("inventory", help="Discover and validate third-party Compose images.")
    inv.add_argument("--repo-root", default=".", help="Repository root containing Compose files.")
    inv.add_argument("--scope", choices=("all", "production", "test"), default="all")
    inv.add_argument("--check-grype-config", default=None, help="Path to .grype.yaml to audit.")
    inv.add_argument("--matrix-out", default=None, help="Append matrix/count to GITHUB_OUTPUT file.")
    inv.add_argument("--summary-out", default=None, help="Append Markdown summary table to file.")
    inv.set_defaults(func=_cmd_inventory)

    ver = subparsers.add_parser("verify-sarif", help="Validate Grype outcome and SARIF output.")
    ver.add_argument("--image", required=True)
    ver.add_argument("--category", required=True)
    ver.add_argument("--scope", choices=("production", "test"), required=True)
    ver.add_argument("--outcome", required=True)
    ver.add_argument("--sarif", default="")
    ver.add_argument("--scoped-sarif", type=Path, help="Write a new SARIF file with Code scanning scope tags.")
    ver.add_argument("--out", default=None, help="Append status/upload/findings to GITHUB_OUTPUT file.")
    ver.add_argument("--summary-out", default=None, help="Append Markdown status summary to file.")
    ver.set_defaults(func=_cmd_verify_sarif)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
