"""The shell findings of the security review (F6 to F11), checked on the scripts.

F6 and F7: the version read from the candidate's tree names a directory and an
archive, and reaches a sed expression run as root, so it must be a semantic version.
F8: the database password of the OpenCTI check is in a 700 directory.
F9: the smoke's .secrets/ is 700, as setup.sh makes it.
F10: lock.sh puts uv and its .in files in a private directory, removed on exit,
not at fixed names in /tmp.
F11: setup.sh leaves .env at 600; the dev container (uid 1001, checkout bind-mounted)
gets the variables through env_file and does not open the file.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CLEAN = ROOT / "scripts" / "check_clean_install.sh"
OPENCTI = ROOT / "scripts" / "check_opencti_candidate.sh"
SMOKE = ROOT / "scripts" / "docker_smoke.sh"
LOCK = ROOT / "scripts" / "lock.sh"

pytestmark = pytest.mark.skipif(not shutil.which("bash"), reason="the scripts are shell")

# A stand-in for pip: records nothing, but puts a uv where --target points, as pip would.
FAKE_PIP = """#!/bin/sh
target=""
while [ $# -gt 0 ]; do
    if [ "$1" = "--target" ]; then target="$2"; fi
    shift
done
mkdir -p "$target/bin"
: > "$target/bin/uv"
"""


def _lines(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8").splitlines()


def _index(path: Path, line: str) -> int:
    found = [i for i, text in enumerate(_lines(path)) if text.strip() == line]
    assert len(found) == 1, f"{line!r} must appear once in {path.name}, found {len(found)}"
    return found[0]


def _version_check_line() -> str:
    found = [text for text in _lines(CLEAN) if '[ -z "$tree_version" ]' in text]
    assert len(found) == 1, "the tree_version check must be one line, so the test can run it"
    return found[0]


def _run_version_check(version: str) -> subprocess.CompletedProcess[str]:
    script = (
        'unusable() { echo "check_clean_install: $*" >&2; exit 2; }\n'
        'COMMIT=0123456789abcdef0123456789abcdef01234567\n'
        'tree_version="$1"\n'
        + _version_check_line() + "\n"
        + 'echo accepted\n'
    )
    return subprocess.run(["bash", "-c", script, "check", version], capture_output=True, text=True)


@pytest.mark.parametrize("version", ["1.2.3", "1.2.3-rc.1", ""])
def test_clean_install_accepts_a_semantic_version_or_none(version: str) -> None:
    done = _run_version_check(version)
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "accepted"


@pytest.mark.parametrize("version", ["1.2.3;id", "../../x", "$(id)", "1.2.3\n1.2.4", "1.2"])
def test_clean_install_refuses_anything_else(version: str) -> None:
    done = _run_version_check(version)
    assert done.returncode == 2
    assert "not a semantic version" in done.stderr
    assert "accepted" not in done.stdout


def test_clean_install_checks_the_version_before_it_names_a_path() -> None:
    check = _index(CLEAN, _version_check_line().strip())
    assert check < _index(CLEAN, 'NEW_VERSION="${tree_version:-0.0.0}+g${COMMIT:0:7}"')


def test_clean_install_commit_is_a_full_sha_before_git_reads_it() -> None:
    text = CLEAN.read_text(encoding="utf-8")
    assert '[[ "$COMMIT" =~ ^[0-9a-f]{40}$ ]]' in text
    assert text.index('[[ "$COMMIT" =~ ^[0-9a-f]{40}$ ]]') < text.index('tree_version="$("')


def test_opencti_password_is_in_a_700_directory() -> None:
    text = OPENCTI.read_text(encoding="utf-8")
    assert _index(OPENCTI, 'mkdir -m 700 "$TMP/secrets"') < _index(
        OPENCTI, 'secret 24 >"$TMP/secrets/db_password" && chmod 644 "$TMP/secrets/db_password"'
    )
    # The old place, world-readable in the 755 directory, is gone.
    assert '"$TMP/db_password' not in text
    assert "$TMP/db_password:/run/secrets" not in text


def test_opencti_override_mounts_the_password_from_the_secrets_directory() -> None:
    text = OPENCTI.read_text(encoding="utf-8")
    assert text.count('"$TMP/secrets/db_password:/run/secrets/db_password:ro"') == 3   # app, worker, postgres


def test_smoke_makes_the_secrets_directory_owner_only() -> None:
    assert _lines(SMOKE)[_index(SMOKE, "mkdir -p .secrets") + 1] == "chmod 700 .secrets"


def test_lock_puts_its_files_in_a_private_directory_removed_on_exit() -> None:
    text = LOCK.read_text(encoding="utf-8")
    assert "/tmp/" not in text
    assert 'WORK="$(mktemp -d)"' in text
    assert "trap 'rm -rf \"$WORK\"' EXIT" in text
    assert '--target "$WORK/uv"' in text
    assert 'UV="$WORK/uv/bin/uv"' in text
    assert '> "$WORK/torch.in"' in text


def test_lock_block_runs_and_removes_its_directory(tmp_path: Path) -> None:
    lines = _lines(LOCK)
    start = lines.index('WORK="$(mktemp -d)"')
    end = lines.index("fi", start)
    block = "\n".join(lines[start : end + 1])
    (tmp_path / "bin").mkdir()
    fake = tmp_path / "bin" / "pip"
    fake.write_text(FAKE_PIP, encoding="utf-8")
    fake.chmod(0o755)
    env = {k: v for k, v in os.environ.items() if k != "UV"}
    env.update(PATH=f"{tmp_path / 'bin'}{os.pathsep}{env['PATH']}", TMPDIR=str(tmp_path))
    script = "set -eu\n" + block + '\necho "$UV"\n'
    done = subprocess.run(["sh", "-c", script], capture_output=True, text=True, env=env, cwd=ROOT / "requirements")
    assert done.returncode == 0, done.stderr
    uv = Path(done.stdout.strip())
    work = uv.parent.parent.parent
    assert work.parent == tmp_path              # mktemp -d under TMPDIR, not /tmp
    assert not work.exists()                    # the trap removed it on exit


def test_setup_makes_env_owner_only_and_dev_does_not_read_it() -> None:
    assert "chmod 600 .env" in (ROOT / "setup.sh").read_text(encoding="utf-8")
    assert 'PYTHON_DOTENV_DISABLED: "1"' in (ROOT / "compose.yaml").read_text(encoding="utf-8")


@pytest.mark.parametrize("script", [CLEAN, OPENCTI, SMOKE, LOCK, ROOT / "setup.sh"])
def test_modified_shell_scripts_parse(script: Path) -> None:
    done = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
