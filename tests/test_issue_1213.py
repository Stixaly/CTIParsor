"""Issue #1213 — cinq petits desyncs (B), chacun épinglé par un test statique.

1. TESTING.md / CONTRIBUTING.md comptaient cinq fuzzers ; `fuzz/` en contient
   sept (`office_intake` et `taxii_response` inclus) et la matrice de
   .github/workflows/fuzz.yml en a sept depuis #1218 — fuzz.yml lui-même est
   modifié par le lot #1218, pas ici.
2. .env.example : l'index # SECTIONS s'arrêtait à la section 14 ; les sections
   15 (OpenCTI export, #677) et 16 (TAXII 2.1 push client, #1023) existaient
   dans le corps du fichier sans être listées.
3. ADR-0054 nommait `node:24-bookworm-slim` pour `frontend-dev` / le stage `ui`
   ; Dockerfile:20 et compose.yaml:462 épinglent `node:26-bookworm-slim` par
   digest — l'ADR gagne un amendement daté 2026-12-19, et l'index
   docs/adr/README.md le mentionne.
4. .dockerignore ignorait trois scripts offline dont les noms n'existaient
   plus (package_offline.sh, check_offline_bundle.sh, offline_lib.sh) ; les
   vrais scripts offline docker (…_docker.sh) étaient copiés dans l'image par
   `COPY scripts/` — les noms périmés sont remplacés par les vrais.
5. api/routes/policy.py disait que l'alias merge de Stage 4b est « default on » ;
   le défaut est False (pipeline/stage4b_graph_completion.py `_DEFAULTS`,
   docs/api.md) — commentaire corrigé.

Tout est statique : aucun Docker, aucun réseau, aucune base de données.
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


# ── Point 1 : compteurs fuzz — 7 cibles dans fuzz/, 7 en matrice depuis #1218

FUZZ_TARGETS = sorted(p.stem.removeprefix("fuzz_") for p in (ROOT / "fuzz").glob("fuzz_*.py"))


def test_fuzz_dir_holds_seven_targets() -> None:
    assert FUZZ_TARGETS == [
        "baseline_intake",
        "dates",
        "office_intake",
        "report_text",
        "rule_gates",
        "spotlight",
        "taxii_response",
    ]


def test_testing_md_says_seven_targets_and_lists_each_one() -> None:
    doc = _read("TESTING.md")
    assert "Seven Atheris targets in `fuzz/`" in doc
    assert "Five Atheris targets" not in doc
    start = doc.index("### Attacker-facing parsers (fuzzing, ADR-0081)")
    section = doc[start : doc.index("### Frontend", start)]
    for target in FUZZ_TARGETS:
        assert f"- `{target}`:" in section, f"{target} missing from the TESTING.md fuzz list"
    # taxii_response est dans la matrice fuzz.yml depuis #1218 (lot #1218)
    assert "taxii_response" in section and "#1218" in section and "matrix" in section


def test_testing_md_workflows_paragraph_says_seven_targets() -> None:
    doc = _read("TESTING.md")
    assert "**Fuzzing** (`fuzz.yml`) runs the seven" in doc
    assert "runs the five" not in doc


def test_contributing_md_counts_four_of_the_seven_fuzzers() -> None:
    doc = _read("CONTRIBUTING.md")
    assert "four of the seven fuzzers" in doc
    assert "four of the five fuzzers" not in doc


# ── Point 2 : .env.example — le TOC liste les 16 sections du corps ────────────

def test_env_example_toc_lists_every_section_of_the_body() -> None:
    env = _read(".env.example")
    toc_start = env.index("# SECTIONS")
    toc_end = env.index("# ====", toc_start)
    toc = env[toc_start:toc_end]
    toc_nums = [int(n) for n in re.findall(r"^#\s+(\d+)\. ", toc, flags=re.M)]
    assert toc_nums == list(range(1, 17)), f"TOC sections: {toc_nums}"
    # Chaque section du corps commence par une bannière "# ====" suivie de "# N. …"
    # (une espace après le #, contre trois dans le TOC ; le titre de la 15 tient sur deux lignes).
    body_nums = [int(n) for n in re.findall(r"^# =+\n# (\d+)\. ", env, flags=re.M)]
    assert body_nums == list(range(1, 17)), f"body sections: {body_nums}"
    assert "#   15. OpenCTI export (#677, ADR-0118)" in toc
    assert "#   16. TAXII 2.1 push client (#1023, ADR-0137)" in toc


# ── Point 3 : ADR-0054 — amendement daté node 24 → 26 ─────────────────────────

def test_adr_0054_appends_a_dated_node_26_amendment() -> None:
    adr = _read("docs/adr/0054-full-docker-installation.md")
    marker = "## Amendment (2026-12-19)"
    assert marker in adr, "no 2026-12-19 amendment in ADR-0054"
    amendment = adr[adr.index(marker) :]
    assert "node:26-bookworm-slim" in amendment
    assert "24 → 26" in amendment
    assert "Dockerfile:20" in amendment and "compose.yaml:462" in amendment


def test_the_pinned_images_are_the_source_of_truth_for_node_26() -> None:
    dockerfile = _read("Dockerfile")
    compose = _read("compose.yaml")
    assert re.search(r'^ARG NODE_IMAGE="node:26-trixie-slim@sha256:[0-9a-f]{64}"', dockerfile, flags=re.M)
    assert re.search(r"^    image: node:26-trixie-slim@sha256:[0-9a-f]{64}$", compose, flags=re.M)


def test_adr_index_mentions_the_0054_amendment() -> None:
    readme = _read("docs/adr/README.md")
    row = next(line for line in readme.splitlines() if line.startswith("| [0054]("))
    assert "Amended 2026-12-19" in row
    assert "node:26-bookworm-slim" in row


# ── Point 4 : .dockerignore — les vrais noms des scripts offline docker ──────────

OFFLINE_DOCKER_SCRIPTS = (
    "scripts/package_offline_docker.sh",
    "scripts/check_offline_bundle_docker.sh",
    "scripts/offline_lib_docker.sh",
)
STALE_SCRIPT_NAMES = (
    "scripts/package_offline.sh",
    "scripts/check_offline_bundle.sh",
    "scripts/offline_lib.sh",
)


def test_dockerignore_excludes_the_real_offline_docker_scripts() -> None:
    ignore = _read(".dockerignore")
    for rel in OFFLINE_DOCKER_SCRIPTS:
        assert rel in ignore, f"{rel} not ignored anymore — COPY scripts/ would ship it"
        assert (ROOT / rel).is_file(), f"{rel} is ignored but does not exist"


def test_dockerignore_no_longer_names_the_perished_scripts() -> None:
    ignore = _read(".dockerignore")
    for rel in STALE_SCRIPT_NAMES:
        assert rel not in ignore
        assert not (ROOT / rel).exists(), f"{rel} exists again — the ignore would be right"


def test_dockerignore_ignores_only_those_scripts_under_scripts() -> None:
    ignored = {
        line.strip()
        for line in _read(".dockerignore").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    }
    scripts_ignored = {entry for entry in ignored if entry.startswith("scripts/")}
    # #1155: the replay harness of Stage 4 is a dev tool, not part of the image either.
    assert scripts_ignored == set(OFFLINE_DOCKER_SCRIPTS) | {"scripts/stage4_replay.py"}


# ── Point 5 : policy.py — l'alias merge est off par défaut, pas on ─────────────

def test_policy_route_comment_says_alias_defaults_off() -> None:
    src = _read("api/routes/policy.py")
    assert '"alias": bool,' in src
    assert "alias merge (default off" in src
    assert "alias merge (default on)" not in src


def test_stage4b_defaults_are_the_source_of_truth_alias_false() -> None:
    src = _read("pipeline/stage4b_graph_completion.py")
    start = src.index("_DEFAULTS = {")
    defaults = src[start : src.index("}", start)]
    assert '"alias": False' in defaults
    assert '"transitive": True' in defaults  # inchangé, lui est bien on par défaut
