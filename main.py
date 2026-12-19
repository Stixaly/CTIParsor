"""
CTI Report → STIX 2.1 Pipeline

Usage — single file:
    python main.py input/rapport_apt29.pdf

Usage — all files in input/:
    python main.py --input-dir input/

Usage — custom output:
    python main.py input/rapport.pdf --output output/apt29_bundle.json
"""
import argparse
import json
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

# Before any project import.  api.logging_config reads LOG_LEVEL, LOG_FORMAT,
# LOG_FILE, MAX_LOG_SIZE and LOG_BACKUP_COUNT at import time, and the only
# load_dotenv() on this path used to be the one inside stage3_llm, which runs
# later: those five were ignored by this CLI when set in .env.  A variable
# already set in the environment still wins (override=False).
load_dotenv(Path(__file__).resolve().parent / ".env")

from pipeline.orchestrator import (  # noqa: E402
    MANDATORY_STAGES,
    STAGE_LABELS,
    Document,
    Hooks,
    RunOptions,
    RunResult,
    StageRequired,
    run_document,
)
from pipeline.stage4_stix_mapping import tlp_default  # noqa: E402
from pipeline.stage5_validation import (  # noqa: E402
    ValidationResult,
    export_path,
    print_bundle_summary,
)

SUPPORTED_EXTENSIONS = {".pdf", ".docx", ".pptx", ".xlsx", ".csv", ".html", ".htm", ".txt", ".md"}


@dataclass(frozen=True)
class RunOutcome:
    """What run_pipeline did with one report.  `ok` is what its exit status
    counts; `written` is the file Stage 5 wrote, under its `_invalid` name when
    the schemas refused the bundle, or None when no file was written.  Truthy
    when `ok`."""

    ok: bool
    written: str | None = None

    def __bool__(self) -> bool:
        return self.ok


class _ConsoleHooks(Hooks):
    """The CLI's side of a run: print each stage as it completes, and apply
    the same relationship policy the API worker would (ADR-0059)."""

    def __init__(self, policy_source: str = "db"):
        self.policy_source = policy_source

    def policy(self) -> dict | None:
        src = self.policy_source
        if src == "none":
            print("      Politique de relations : aucune (--policy none)")
            return None
        if src != "db":
            policy = json.loads(Path(src).read_text(encoding="utf-8"))
            print(f"      Politique de relations : {src}")
            return policy
        from api.db import load_relationship_policy
        try:
            policy = load_relationship_policy()
        except Exception as exc:
            print(f"      Politique de relations : aucune — base injoignable ({type(exc).__name__}); "
                  "le worker, lui, appliquerait la politique enregistrée")
            return None
        print("      Politique de relations : " +
              ("celle enregistrée dans la base" if policy else "aucune enregistrée"))
        return policy

    def progress(self, event: str, data: dict) -> None:
        if event != "stage":
            return
        stage = data.get("stage")
        if stage == 1:
            print(f"[1/5] Ingestion : {data['chars']} caractères → {data['chunks']} chunks")
        elif stage == 2:
            print(f"[2/5] Extraction : {data['entities']} entités "
                  f"(gazetteer {data['gazetteer']}, TTP sémantiques {data['semantic_ttps']}, "
                  f"CyNER {data['cyner']}, GLiNER {data['gliner']}, alias {data['alias_list']})")
        elif stage == 3:
            print(f"\r[3/5] LLM : chunk {data['chunk']}/{data['total']}", end="", flush=True)
            if data["chunk"] == data["total"]:
                print()
        elif stage == 4:
            cov = data["ioc_coverage"]
            print(f"[4/5] STIX 2.1 : {data['objects']} objets — IoC avec Indicator : "
                  f"{cov['with_indicator']}/{cov['total']}")
        elif stage == 5:
            print(f"[5/5] Validation : {'OK' if data['valid'] else 'ERREURS'}")


def _print_stages(result: RunResult) -> None:
    print("\n  Étapes :")
    for o in result.stages:
        counts = ", ".join(f"{k}={v}" for k, v in o.counts.items())
        detail = " — ".join(part for part in (o.reason, counts) if part)
        print(f"    {o.stage:<5}{STAGE_LABELS.get(o.stage, ''):<27}{o.status:<9}{detail}")


def prepare_store() -> bool:
    """Bring the database to this code's schema, as the API and every worker
    do at start (ADR-0077), and say once when the run goes without it.

    The CLI used to skip this: on a database with no tables yet it called the
    store unreachable for the policy and failed Stage 2f on `relation
    "cve_cache" does not exist` (audit 8.1.11).  A database this code cannot
    migrate (newer than the code, an edited migration, a cluster that lost
    its data) stops the CLI as it stops the API.  Returns whether the store
    can be used."""
    from api import db
    from api.migrate import MigrationError

    if not db.DATABASE_URL:
        print("Base : aucune (DATABASE_URL non défini) — ni politique de relations, "
              "ni listes d'analyste, ni cache CVE")
        return False
    unreachable = (ValueError,) + db.DB_ERRORS   # a malformed URL, or no server
    try:
        db.init_db()
    except MigrationError as exc:
        sys.exit(f"[ERREUR] Base : {exc}")
    except unreachable as exc:
        print(f"Base injoignable ({type(exc).__name__}) — ni politique de relations, "
              "ni listes d'analyste, ni cache CVE")
        return False
    return True


def _bundle_bytes_for_taxii(result: RunResult, written: str | None) -> bytes | None:
    if written is not None and Path(written).is_file():
        return Path(written).read_bytes()
    bundle = result.bundle
    if bundle is None:
        return None
    if isinstance(bundle, (bytes, bytearray)):
        return bytes(bundle)
    if isinstance(bundle, dict):
        return json.dumps(bundle).encode("utf-8")
    if hasattr(bundle, "serialize"):
        return bundle.serialize().encode("utf-8")
    return None


def run_pipeline(input_file: str, output_file: str, options: RunOptions | None = None,
                 policy_source: str = "db", push_taxii: bool = False) -> RunOutcome:
    """One report through the same pipeline the API worker runs (ADR-0059).
    The outcome names the file written: Stage 5 writes `output_file`, or its
    `_invalid` sibling when it refuses the bundle (`export_path`)."""
    print(f"\n{'='*50}")
    print(f"  Rapport : {Path(input_file).name}")
    print(f"  Sortie  : {output_file}")
    print(f"{'='*50}\n")

    document = Document(file_path=input_file, original_filename=Path(input_file).name,
                        output_path=output_file)
    try:
        options = options or RunOptions.from_env()
        result = run_document(document, options, _ConsoleHooks(policy_source))
    except (FileNotFoundError, ValueError, StageRequired) as exc:
        print(f"      [ERREUR] {exc}")
        return RunOutcome(False)

    type_counts: dict[str, int] = {}
    for e in result.entities:
        type_counts[e.entity_type.value] = type_counts.get(e.entity_type.value, 0) + 1
    for t, c in sorted(type_counts.items()):
        print(f"      {t:<20} {c}")
    llm = result.llm_result
    if llm is not None and result.ran("3"):
        print(f"      LLM — Threat actors : {len(llm.threat_actors)} — Malwares : "
              f"{len(llm.malware_families)} — TTPs : {len(llm.ttps)} — "
              f"Relations : {len(llm.relationships)}")
    cov = result.ioc_coverage or {}
    for m in cov.get("missing_indicator", [])[:10]:
        print(f"        [!] no indicator: [{m['type']}] {m['value']}")
    if result.bundle is not None:
        print_bundle_summary(result.bundle)
    _print_stages(result)

    # None: Stage 5 did not run. That is a success only when the user disabled
    # Stage 4 or 5; a bundle that was never built for another reason still
    # fails the run, as before (#457).
    skipped_by_user = result.valid is None and bool({"4", "5"} & options.disabled)
    valid = bool(result.valid) or skipped_by_user
    if result.validation == "unverified":
        status = "OK (validation skipped — schemas missing)"
    elif skipped_by_user:
        status = "OK (validation skipped — stage 4 or 5 disabled)"
    elif result.valid:
        status = "OK"
    else:
        status = "VALIDATION ERRORS"
    print(f"  [{status}] {Path(input_file).name}")

    written = None
    if result.validation is not None:     # Stage 5 ran and exported the bundle
        written = export_path(output_file, ValidationResult(result.validation))
        if written != output_file:
            print(f"      Écrit (refusé par la validation) : {written}")
    if push_taxii:
        if result.validation != "validated":
            print(
                f"      [ERREUR] Push TAXII refusé : la validation du bundle est "
                f"{result.validation!r} ('validated' requis)"
            )
            return RunOutcome(False, written)
        bundle_bytes = _bundle_bytes_for_taxii(result, written)
        if bundle_bytes is None:
            print("      [ERREUR] Push TAXII refusé : bundle STIX indisponible")
            return RunOutcome(False, written)
        from api.taxii_client import TaxiiError, extract_bundle_tlp, push_validated_bundle_from_env
        try:
            bundle_tlp = extract_bundle_tlp(bundle_bytes)
            effective_tlp = bundle_tlp if bundle_tlp is not None else tlp_default()
            push_res = push_validated_bundle_from_env(bundle_bytes, tlp_level=effective_tlp)
        except (TaxiiError, ValueError) as exc:
            print(f"      [ERREUR] Push TAXII échoué : {exc}")
            return RunOutcome(False, written)
        print(
            f"      TAXII 2.1 : {push_res.objects_sent} objets en {push_res.batches} lot(s) "
            f"— statut {push_res.status} (clé {push_res.idempotency_key[:12]})"
        )
        if push_res.failure_count:
            # The server accepted the push but reported failures: the run is not
            # a success, and the count is printed, not swallowed (#1275).
            print(
                f"      [ERREUR] Push TAXII : {push_res.failure_count} objet(s) en échec "
                f"(failure_count={push_res.failure_count})"
            )
            return RunOutcome(False, written)
    return RunOutcome(valid, written)


def run_directory(input_dir: str, output_dir: str, options: RunOptions | None = None,
                  policy_source: str = "db", push_taxii: bool = False) -> None:
    """Process all supported files found in input_dir."""
    input_path = Path(input_dir)
    output_path = Path(output_dir)

    if not input_path.exists():
        print(f"[ERREUR] Dossier introuvable : {input_dir}")
        sys.exit(1)
    if not input_path.is_dir():
        print(f"[ERREUR] Pas un dossier : {input_dir}")
        sys.exit(1)

    files = sorted([
        f for f in input_path.iterdir()
        if f.is_file() and f.suffix.lower() in SUPPORTED_EXTENSIONS
    ])

    if not files:
        print(f"[INFO] Aucun fichier supporté trouvé dans {input_dir}")
        print(f"       Formats acceptés : {', '.join(SUPPORTED_EXTENSIONS)}")
        sys.exit(0)

    print(f"\n{len(files)} fichier(s) trouvé(s) dans {input_dir}/")
    for f in files:
        print(f"  - {f.name}")

    output_path.mkdir(parents=True, exist_ok=True)

    # Every bundle path is planned before the first file runs (#722).
    plan = plan_bundle_paths(files, output_path)
    print("\nSorties prévues :")
    for file, output_file in zip(files, plan, strict=True):
        print(f"  - {file.name}  →  {output_file.name}")

    results: list[tuple[str, bool, str | None]] = []
    for file, output_file in zip(files, plan, strict=True):
        # One file that raises an unexpected exception is a failure, not the end of
        # the batch (#609): it is recorded as ✖ and the next files still run.
        try:
            if push_taxii:
                outcome = run_pipeline(str(file), str(output_file), options, policy_source, push_taxii=True)
            else:
                outcome = run_pipeline(str(file), str(output_file), options, policy_source)
        except Exception as exc:
            print(f"      [ERREUR] {type(exc).__name__}: {exc}")
            outcome = RunOutcome(False)
        # A replacement pipeline may return a plain bool: a success then has the planned path.
        if isinstance(outcome, RunOutcome):
            results.append((file.name, bool(outcome), outcome.written))
        else:
            results.append((file.name, bool(outcome), str(output_file) if outcome else None))

    # Final summary, with the paths that were written
    print(f"\n{'='*50}")
    print(f"  RÉSUMÉ — {len(files)} rapport(s) traité(s)")
    print(f"{'='*50}")
    for name, ok, written in results:
        icon = "✔" if ok else "✖"
        where = written or "aucun fichier écrit"
        print(f"  {icon}  {name}  →  {where}")
    print()

    failed = [name for name, ok, _ in results if not ok]
    if failed:
        sys.exit(1)


def plan_bundle_paths(files: list[Path], output_dir: Path) -> list[Path]:
    """The bundle path of each file of a batch, in the order of `files`.

    A file keeps its stem as the name when no other file of the batch has the
    same stem, ignoring case.  Files that share a stem keep their extension
    in the name (`report_md`, `report_txt`, #290).  Then each shared name is
    made unique against every name of the batch, ignoring case: a name already
    taken gets `_2`, `_3`, ... after the base.  Simple names are claimed first,
    so a name that did not collide never changes.  Nothing is written here.

    Every bundle name ends with `_bundle.json`, and a bundle Stage 5 refuses is
    written with `_bundle_invalid.json` for the same stem: an invalid name
    therefore never equals the planned name of another file."""
    stems = Counter(f.stem.lower() for f in files)
    names: list[str | None] = [
        f.stem if stems[f.stem.lower()] == 1 else None for f in files
    ]
    taken = {name.lower() for name in names if name is not None}
    for i, f in enumerate(files):
        if names[i] is not None:
            continue
        base = f"{f.stem}_{f.suffix.lstrip('.')}"
        name, n = base, 1
        while name.lower() in taken:
            n += 1
            name = f"{base}_{n}"
        taken.add(name.lower())
        names[i] = name
    return [output_dir / f"{name}_bundle.json" for name in names]


def build_parser() -> argparse.ArgumentParser:
    """The pipeline CLI's arguments.  A stable surface (docs/support-policy.md):
    scripts/contract.py records them in contract/cli.json."""
    parser = argparse.ArgumentParser(
        description="Convertit des rapports CTI en bundles STIX 2.1",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Exemples :
  # Traiter un seul fichier
  python main.py input/rapport_apt29.pdf

  # Traiter tous les fichiers du dossier input/
  python main.py --input-dir input/

  # Spécifier le dossier de sortie
  python main.py --input-dir input/ --output-dir output/
        """,
    )

    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "file",
        nargs="?",
        help="Chemin vers un rapport CTI (pdf, docx, pptx, xlsx, csv, html, txt)",
    )
    group.add_argument(
        "--input-dir",
        metavar="DIR",
        help="Traiter tous les fichiers supportés d'un dossier (défaut : input/)",
    )

    parser.add_argument(
        "--output",
        default="output/bundle.json",
        help="Fichier de sortie pour un traitement unitaire (défaut : output/bundle.json)",
    )
    parser.add_argument(
        "--output-dir",
        default="output",
        help="Dossier de sortie pour le traitement par lot (défaut : output/)",
    )

    parser.add_argument(
        "--disable-stage", action="append", default=[], metavar="ID",
        help="Désactiver une étape (répétable ou séparé par des virgules), p. ex. 2d,2e. "
             "Identifiants : " + ", ".join(s for s in STAGE_LABELS if s not in MANDATORY_STAGES)
             + " ; ne se désactivent pas : " + ", ".join(sorted(MANDATORY_STAGES)),
    )
    parser.add_argument(
        "--require-stage", action="append", default=[], metavar="ID",
        help="Échouer si cette étape ne s'exécute pas (p. ex. 3 pour exiger le LLM)",
    )
    parser.add_argument(
        "--policy", default="db", metavar="db|none|FICHIER",
        help="Politique de relations : celle enregistrée dans la base (défaut, comme le worker), "
             "aucune, ou un fichier JSON",
    )
    parser.add_argument(
        "--no-llm", action="store_true",
        help="Ne pas appeler le LLM (équivaut à --disable-stage 3)",
    )
    parser.add_argument(
        "--push-taxii", action="store_true",
        help="Pousser le bundle STIX validé vers le serveur TAXII 2.1 configuré",
    )
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    def _ids(values: list[str]) -> set[str]:
        return {v.strip() for raw in values for v in raw.split(",") if v.strip()}

    disabled = _ids(args.disable_stage) | ({"3"} if args.no_llm else set())
    try:
        options = RunOptions.from_env(disabled=disabled, required=_ids(args.require_stage))
        tlp_default()   # a bad STIX_TLP is refused here, never a guessed marking (ADR-0073)
    except ValueError as exc:
        parser.error(str(exc))

    prepare_store()
    if args.input_dir:
        if args.push_taxii:
            run_directory(args.input_dir, args.output_dir, options, args.policy, push_taxii=True)
        else:
            run_directory(args.input_dir, args.output_dir, options, args.policy)
    else:
        if args.push_taxii:
            success = run_pipeline(args.file, args.output, options, args.policy, push_taxii=True)
        else:
            success = run_pipeline(args.file, args.output, options, args.policy)
        sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()
