"""The community files added for issue #941, and the promises they make.

GitHub reads ``CITATION.cff`` and ``.github/CODEOWNERS`` itself and says nothing when
they are wrong: a stale version, a personal name where an entity belongs, or a
code-owner rule that points at nobody would reach ``main`` unseen.  Nothing else in
CI reads these files, so the checks live here.  Each check is a pure function of the
file's text, so a corrupted copy can be run through it (see the status report).
"""
from __future__ import annotations

import ast
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
CITATION = ROOT / "CITATION.cff"
COC = ROOT / "CODE_OF_CONDUCT.md"
CODEOWNERS = ROOT / ".github" / "CODEOWNERS"
SUPPORT = ROOT / "SUPPORT.md"
GOVERNANCE = ROOT / "GOVERNANCE.md"
EDITORCONFIG = ROOT / ".editorconfig"
PRECOMMIT = ROOT / ".pre-commit-config.yaml"
CI_LOCK = ROOT / "requirements" / "requirements-ci.lock.txt"
#: The hooks that must run the version the CI lock installs: package -> hook repository.
LOCKED_HOOKS = {"ruff": "astral-sh/ruff-pre-commit", "reuse": "fsfe/reuse-tool"}

#: The files issue #941 adds.  The licence text under ``LICENSES/`` is not one of
#: them: licence texts are third-party and are exempt from the e-mail check.
NEW_FILES = [COC, CITATION, CODEOWNERS, SUPPORT, GOVERNANCE, EDITORCONFIG, PRECOMMIT]

#: The private reporting channel, the same one SECURITY.md gives.
ADVISORY = "https://github.com/Stixaly/CTIParsor/security/advisories/new"
#: A generic e-mail address: a local part, an @, and a domain with a dotted suffix.
#: ``@Stixaly`` in CODEOWNERS is not one: it has no local part and no dotted domain.
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def _pipeline_version() -> str:
    """``pipeline.__version__``, read from the source so the test needs no import."""
    tree = ast.parse((ROOT / "pipeline" / "__init__.py").read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "__version__":
                    value = ast.literal_eval(node.value)
                    assert isinstance(value, str), "pipeline.__version__ is not a string"
                    return value
    raise AssertionError("pipeline/__init__.py has no __version__")


def _repo_licence() -> str:
    """The SPDX id of the default annotation in REUSE.toml, the one covering ``**``."""
    text = (ROOT / "REUSE.toml").read_text(encoding="utf-8")
    for block in text.split("[[annotations]]")[1:]:
        if re.search(r'^\s*path\s*=\s*"\*\*"', block, re.M):
            match = re.search(r'^\s*SPDX-License-Identifier\s*=\s*"([^"]+)"', block, re.M)
            if match:
                return match.group(1)
    raise AssertionError('REUSE.toml has no default annotation for path = "**"')


def _citation_problems(text: str, version: str, licence: str) -> list[str]:
    """What is wrong with a CITATION.cff, given the version and licence it must state."""
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        return [f"CITATION.cff is not valid YAML: {exc}"]
    if not isinstance(data, dict):
        return ["CITATION.cff is not a YAML mapping"]
    problems: list[str] = []
    if data.get("version") != version:
        problems.append(f"version {data.get('version')!r} != pipeline.__version__ {version!r}")
    if data.get("license") != licence:
        problems.append(f"license {data.get('license')!r} != the repository licence {licence!r}")

    def scan(node: object, where: str) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if key in ("email", "given-names", "family-names"):
                    problems.append(f"forbidden author field {key!r} at {where}")
                scan(value, f"{where}.{key}")
        elif isinstance(node, list):
            for index, item in enumerate(node):
                scan(item, f"{where}[{index}]")

    scan(data, "root")
    return problems


def _coc_problems(text: str) -> list[str]:
    """What is wrong with a code of conduct: a leftover placeholder, or no channel."""
    problems: list[str] = []
    if "[INSERT" in text:
        problems.append("CODE_OF_CONDUCT.md still holds an [INSERT ...] placeholder")
    if ADVISORY not in text:
        problems.append("CODE_OF_CONDUCT.md does not name the private reporting channel")
    return problems


def _precommit_problems(text: str, lock: str) -> list[str]:
    """What is wrong with .pre-commit-config.yaml: a short rev, or a ruff or reuse that drifts."""
    problems: list[str] = []
    revs = re.findall(r"rev:\s*(\S+)", text)
    if not revs:
        problems.append("no rev: line found in .pre-commit-config.yaml")
    for rev in revs:
        if not re.fullmatch(r"[0-9a-f]{40}", rev):
            problems.append(f"rev {rev!r} is not a 40-character commit SHA")
    for package, repo in LOCKED_HOOKS.items():
        locked = re.search(rf"(?m)^{package}==(\d+\.\d+\.\d+)", lock)
        stated = re.search(rf"{re.escape(repo)}\s*\n\s*rev:\s*\S+\s*#\s*v(\d+\.\d+\.\d+)", text)
        if not locked:
            problems.append(f"the CI lock does not pin {package}")
        elif not stated:
            problems.append(f"the {package} rev carries no version comment")
        elif stated.group(1) != locked.group(1):
            problems.append(f"the {package} comment says v{stated.group(1)}, the CI lock pins {locked.group(1)}")
    return problems


def _codeowners_problems(text: str) -> list[str]:
    """What is wrong with CODEOWNERS: it must be one ``*`` rule owned by @Stixaly."""
    rules = [line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith("#")]
    if len(rules) != 1:
        return [f"expected exactly one CODEOWNERS rule, found {len(rules)}: {rules}"]
    parts = rules[0].split()
    problems: list[str] = []
    if parts[0] != "*":
        problems.append(f"the rule pattern is {parts[0]!r}, expected '*'")
    if parts[1:] != ["@Stixaly"]:
        problems.append(f"the owners are {parts[1:]!r}, expected ['@Stixaly']")
    return problems


def _email_problems(text: str) -> list[str]:
    found = EMAIL.findall(text)
    return [f"e-mail address found: {found}"] if found else []


def test_citation_cff_states_the_pipeline_version_and_the_repository_licence():
    problems = _citation_problems(CITATION.read_text(encoding="utf-8"), _pipeline_version(), _repo_licence())
    assert not problems, problems


def test_the_code_of_conduct_has_no_placeholder_and_names_the_reporting_channel():
    problems = _coc_problems(COC.read_text(encoding="utf-8"))
    assert not problems, problems


def test_the_new_files_carry_no_e_mail_address():
    problems = []
    for path in NEW_FILES:
        for problem in _email_problems(path.read_text(encoding="utf-8")):
            problems.append(f"{path.name}: {problem}")
    assert not problems, problems


def test_a_hook_that_drifts_from_the_ci_lock_is_reported():
    lock = "ruff==0.16.6 \\\nreuse==6.2.0 \\\n"
    config = (
        "  - repo: https://github.com/astral-sh/ruff-pre-commit\n"
        f"    rev: {'a' * 40}  # v0.16.6\n"
        "  - repo: https://github.com/fsfe/reuse-tool\n"
        f"    rev: {'b' * 40}  # v6.3.0\n"
    )
    assert _precommit_problems(config, lock) == ["the reuse comment says v6.3.0, the CI lock pins 6.2.0"]


def test_every_pre_commit_rev_is_a_full_sha_and_ruff_matches_the_ci_lock():
    problems = _precommit_problems(PRECOMMIT.read_text(encoding="utf-8"), CI_LOCK.read_text(encoding="utf-8"))
    assert not problems, problems


def test_a_conduct_report_is_never_published():
    text = COC.read_text(encoding="utf-8")
    assert "never published" in text and "never shared with the person reported" in text


def test_dependabot_keeps_the_pre_commit_hooks_current():
    config = yaml.safe_load((ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8"))
    [entry] = [u for u in config["updates"] if u.get("package-ecosystem") == "pre-commit"]
    # ruff and reuse follow the CI lock (#1176): a Dependabot bump would drift from it.
    ignored = {rule["dependency-name"] for rule in entry.get("ignore", [])}
    assert ignored == {f"https://github.com/{repo}" for repo in LOCKED_HOOKS.values()}


def test_codeowners_is_one_star_rule_owned_by_the_maintainer():
    problems = _codeowners_problems(CODEOWNERS.read_text(encoding="utf-8"))
    assert not problems, problems
