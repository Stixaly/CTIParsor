"""Issue #1217 — the install scripts: quote stripping parity, secret rights,
FORCE=1 backup, umask, the alpine digest pin, and `bash -n` on them all.

- setup.sh's `env_value` and the Makefile's `.secrets/db_password` recipe must
  read a quoted CTI_DB_PASSWORD the same way: the Makefile already removed one
  pair of matching quotes, env_value did not, so the two paths wrote different
  secrets for `CTI_DB_PASSWORD="..."` (#1217). The parity is tested value by
  value (env_value extracted from setup.sh, the Makefile target run for real),
  then end to end: `bash setup.sh` and `make .secrets/db_password` on the same
  .env must produce byte-identical .secrets/db_password files.
- .secrets/db_password is 644 inside a 700 .secrets after setup.sh and the
  Makefile (#271, #1217): the containers read the file under their own uids,
  so a 600 file stops postgres at start on a native-Linux daemon.
- scripts/db_upgrade.sh runs on a fake `docker` (the pattern of
  test_db_upgrade_issue_539.py): FORCE=1 must pg_dump the TARGET database into
  backups/ before any `pg_restore --clean`, and umask 077 must make the dumps
  and backups/ owner-only. Without FORCE=1 the script still refuses and
  restores nothing.
- alpine is pinned by digest (ALPINE_IMAGE) in the offline bundle scripts
  instead of the floating alpine:latest (#1217).
- bash -n passes on every modified script.
"""
from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
SETUP = REPO / "setup.sh"
MAKEFILE = REPO / "Makefile"
SCRIPTS = [
    "setup.sh",
    "scripts/db_upgrade.sh",
    "scripts/package_offline_docker.sh",
    "scripts/check_offline_bundle_docker.sh",
    "scripts/offline_lib_docker.sh",
]

requires_bash = pytest.mark.skipif(not shutil.which("bash"), reason="the scripts are bash")
requires_make = pytest.mark.skipif(not shutil.which("make") or not shutil.which("sh"),
                                   reason="the secret is written by a make recipe")

COMPOSE = ("services:\n  postgres:\n    image: postgres:18-alpine@sha256:"
           "8b91ad9fee480dd9c050dd82285299bd6922db2a7cf19afb00fdb936ec561ce5\n")

ALPINE_PIN_RE = re.compile(r'^ALPINE_IMAGE="alpine:latest@sha256:([0-9a-f]{64})"$', re.M)


# ── bash -n ─────────────────────────────────────────────────────────────────

@requires_bash
@pytest.mark.parametrize("script", SCRIPTS)
def test_bash_n_passes_on_the_modified_scripts(script):
    done = subprocess.run(["bash", "-n", str(REPO / script)], capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr


# ── Point 1: a quoted CTI_DB_PASSWORD reads the same on both sides ───────────

def _env_value_function() -> str:
    """The `env_value() { ... }` definition, extracted from setup.sh as written."""
    match = re.search(r"^env_value\(\) \{\n.*?^\}\n", SETUP.read_text(encoding="utf-8"), re.S | re.M)
    assert match, "setup.sh has no env_value() helper"
    return match.group(0)


def _setup_env_value(tmp_path: Path, env_bytes: bytes) -> bytes:
    """What setup.sh's env_value reads for CTI_DB_PASSWORD in this .env."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / ".env").write_bytes(env_bytes)
    done = subprocess.run(
        ["bash", "-c", _env_value_function() + '\nprintf \'%s\' "$(env_value CTI_DB_PASSWORD)"'],
        cwd=tmp_path, capture_output=True, timeout=60)
    assert done.returncode == 0, done.stderr
    return done.stdout


def _make_secret(tmp_path: Path, env_bytes: bytes) -> bytes:
    """What `make .secrets/db_password` writes for this .env."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / ".env").write_bytes(env_bytes)
    done = subprocess.run(
        ["make", "-f", str(MAKEFILE), "-C", str(tmp_path), ".secrets/db_password"],
        capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr
    return (tmp_path / ".secrets" / "db_password").read_bytes()


# (env bytes, expected secret) — quotes, CRLF, specials, last line wins, and the
# unbalanced quote both sides must leave alone.
PASSWORD_CASES = [
    (b'CTI_DB_PASSWORD="p a#s$w0rd"\n', b"p a#s$w0rd"),
    (b"CTI_DB_PASSWORD='p a#s$w0rd'\n", b"p a#s$w0rd"),
    (b"CTI_DB_PASSWORD=p a#s$w0rd\n", b"p a#s$w0rd"),
    (b'CTI_DB_PASSWORD="s3cr3t"\r\n', b"s3cr3t"),
    (b'CTI_DB_PASSWORD="ab"cd"\n', b'ab"cd'),
    (b'CTI_DB_PASSWORD="abc\n', b'"abc'),
    (b'CTI_DB_PASSWORD=first\nCTI_DB_PASSWORD="second"\n', b"second"),
    # NB: `CTI_DB_PASSWORD=""` is not a parity case: the Makefile refuses an empty
    # secret on purpose (test_bugfix_892_893_894_895.py), and setup.sh regenerates
    # the password when env_value reads it as empty.
]


@requires_bash
@requires_make
@pytest.mark.parametrize("env_bytes,expected", PASSWORD_CASES,
                         ids=[c[0].decode("utf-8", "replace").strip() for c in PASSWORD_CASES])
def test_a_quoted_password_reads_the_same_in_setup_sh_and_the_makefile(tmp_path, env_bytes, expected):
    """(#1217) env_value removes one pair of matching quotes exactly as the Makefile's case does."""
    assert _setup_env_value(tmp_path / "a", env_bytes) == expected
    assert _make_secret(tmp_path / "b", env_bytes) == expected
    # and the two paths agree byte for byte
    assert _setup_env_value(tmp_path / "c", env_bytes) == _make_secret(tmp_path / "d", env_bytes)


# A `docker` stub good enough for a non-offline `bash setup.sh`: the checks the
# script makes on Docker, nothing else.
SETUP_FAKE_DOCKER = """#!/usr/bin/env bash
case "$*" in
  "info") exit 0 ;;
  "--version") echo "Docker version 29.10.2, build fake" ;;
  "compose version"*) echo "Docker Compose version v2.40.0" ;;
esac
exit 0
"""


def _run_setup_sh(tmp_path: Path, env_bytes: bytes) -> subprocess.CompletedProcess:
    """Run the real setup.sh in a sandbox (its own dir, a stub docker on PATH)."""
    sandbox = tmp_path / "setup-run"
    sandbox.mkdir()
    shutil.copy(SETUP, sandbox / "setup.sh")
    (sandbox / ".env").write_bytes(env_bytes)
    bin_dir = tmp_path / "setup-bin"
    bin_dir.mkdir(exist_ok=True)
    fake = bin_dir / "docker"
    fake.write_text(SETUP_FAKE_DOCKER, encoding="utf-8")
    fake.chmod(0o755)
    env = {"PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}", "HOME": str(tmp_path)}
    return subprocess.run(["bash", "setup.sh"], cwd=sandbox, env=env,
                          capture_output=True, text=True, timeout=120)


@requires_bash
@requires_make
def test_setup_sh_and_make_write_the_same_secret_and_the_rights_hold(tmp_path):
    """(#1217, #271) End to end: quoted password -> identical secret from `bash setup.sh`
    and `make .secrets/db_password`; .secrets/db_password is 644 (the containers' uids read
    it), .secrets 700, .env 600."""
    env_bytes = b'LLM_PROVIDER=anthropic\nANTHROPIC_API_KEY=\nCTI_DB_PASSWORD="s3cr3t p@ss #1 $x"\n'

    done = _run_setup_sh(tmp_path, env_bytes)
    assert done.returncode == 0, done.stdout + done.stderr

    setup_secret = tmp_path / "setup-run" / ".secrets" / "db_password"
    assert setup_secret.read_bytes() == b"s3cr3t p@ss #1 $x"
    assert stat.S_IMODE(setup_secret.stat().st_mode) == 0o644
    assert stat.S_IMODE((tmp_path / "setup-run" / ".secrets").stat().st_mode) == 0o700
    assert stat.S_IMODE((tmp_path / "setup-run" / ".env").stat().st_mode) == 0o600

    assert _make_secret(tmp_path / "make-run", env_bytes) == setup_secret.read_bytes()
    make_secret = tmp_path / "make-run" / ".secrets" / "db_password"
    assert stat.S_IMODE(make_secret.stat().st_mode) == 0o644
    assert stat.S_IMODE(make_secret.parent.stat().st_mode) == 0o700


# ── Points 2+3: db_upgrade.sh on a fake docker ────────────────────────────────

# Answers the calls scripts/db_upgrade.sh makes: `volume inspect` by FAKE_VOLUMES
# (plus the volumes the script itself creates, kept in $FAKE_STATE), the image's
# PG_MAJOR is 18, the legacy volume's PG_VERSION is 17, `run -d --name X` prints a
# container id, and `docker exec` dispatches on the command after the second `sh`:
# pg_isready/pg_dump/pg_restore answer, the row-count psql prints one query whose
# execution prints one "jobs 5" line, the table-count psql prints FAKE_EXISTING.
# Every call is logged to $FAKE_DOCKER_LOG, one line each, in order.
DB_UPGRADE_FAKE_DOCKER = """#!/usr/bin/env bash
echo "$*" >> "$FAKE_DOCKER_LOG"
cmd="$1"; shift || true
case "$cmd" in
  compose|ps|stop|rm|logs) exit 0 ;;
  volume)
    sub="$1"; shift
    name="${@: -1}"
    case "$sub" in
      inspect)
        case " ${FAKE_VOLUMES:-} " in *" $name "*) exit 0 ;; esac
        [ -f "$FAKE_STATE/vol-$name" ] && exit 0
        exit 1 ;;
      create) mkdir -p "$FAKE_STATE"; : > "$FAKE_STATE/vol-$name"; exit 0 ;;
    esac
    exit 0 ;;
  inspect) echo true; exit 0 ;;
  run)
    script=""; name=""; prev=""
    for a in "$@"; do
      [ "$prev" = "-c" ] && script="$a"
      [ "$prev" = "--name" ] && name="$a"
      prev="$a"
    done
    if [ -n "$name" ]; then echo "ctr-$name"; exit 0; fi
    case "$script" in
      *PG_MAJOR*) echo 18 ;;
      *PG_VERSION*) echo 17 ;;
    esac
    exit 0 ;;
  exec)
    # docker exec -i CTR sh -c '...' sh CMD ARGS...
    c=""; [ $# -ge 7 ] && c="${7}"
    shift 7 2>/dev/null || true
    rest="$*"
    case "$c" in
      pg_isready) exit 0 ;;
      pg_dump) echo "FAKE-PGDUMP"; exit 0 ;;
      pg_restore) exit 0 ;;
      psql)
        case "$rest" in
          *"SELECT format"*) echo "SELECT 'jobs', count(*) FROM public.jobs;" ;;
          *"count(*) FROM pg_tables"*) echo "${FAKE_EXISTING:-0}" ;;
          *) while IFS= read -r line; do echo "jobs 5"; done ;;
        esac
        exit 0 ;;
    esac
    exit 0 ;;
esac
exit 0
"""


def _run_db_upgrade(tmp_path: Path, *, force: bool, existing: str) \
        -> tuple[subprocess.CompletedProcess, Path, list[str]]:
    """Run scripts/db_upgrade.sh from a sandbox repo copy on the fake docker.

    Returns the CompletedProcess, the sandbox repo (its backups/ is ./backups),
    and the fake docker's log lines.
    """
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    (repo / ".secrets").mkdir()
    (repo / ".secrets" / "db_password").write_text("secret\n", encoding="utf-8")
    (repo / "compose.yaml").write_text(COMPOSE, encoding="utf-8")
    shutil.copy(REPO / "scripts" / "db_upgrade.sh", repo / "scripts" / "db_upgrade.sh")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    fake = bin_dir / "docker"
    fake.write_text(DB_UPGRADE_FAKE_DOCKER, encoding="utf-8")
    fake.chmod(0o755)
    log = tmp_path / "docker.log"
    env = {"PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}", "HOME": str(tmp_path),
           "FAKE_DOCKER_LOG": str(log), "FAKE_STATE": str(tmp_path / "state"),
           "FAKE_VOLUMES": "ctiparsor1217_pg-data",          # the pre-18 volume exists, holds PG 17
           "FAKE_EXISTING": existing,
           "COMPOSE_PROJECT_NAME": "ctiparsor1217"}
    if force:
        env["FORCE"] = "1"
    done = subprocess.run(["bash", str(repo / "scripts" / "db_upgrade.sh")], cwd=tmp_path, env=env,
                          capture_output=True, text=True, timeout=120)
    return done, repo, log.read_text(encoding="utf-8").splitlines()


@requires_bash
def test_force_1_dumps_the_target_database_before_any_clean_restore(tmp_path):
    """(#1217) FORCE=1: a pg_dump of the TARGET database lands in backups/ and is
    announced, and it happens before the pg_restore --clean that overwrites it."""
    done, repo, log = _run_db_upgrade(tmp_path, force=True, existing="2")
    assert done.returncode == 0, done.stdout + done.stderr

    restore = [i for i, line in enumerate(log) if "pg_restore" in line]
    assert restore, "no pg_restore ran: " + "\n".join(log)
    assert "--clean" in log[restore[0]]
    target_dumps = [i for i, line in enumerate(log)
                    if "pg_dump" in line and "pg-upgrade-import" in line]
    assert target_dumps, "the target database was never dumped: " + "\n".join(log)
    assert target_dumps[0] < restore[0], "the target dump must come before the --clean restore"

    assert "FORCE=1: dumping the existing ctiparsor on PostgreSQL 18 first ->" in done.stdout
    assert "pre-FORCE database is kept at" in done.stdout

    backups = repo / "backups"
    pre_force = list(backups.glob("ctiparsor-pg18-before-force-*.dump"))
    assert len(pre_force) == 1, sorted(p.name for p in backups.iterdir())
    assert pre_force[0].stat().st_size > 0
    assert "before-force" in done.stdout and pre_force[0].name in done.stdout


@requires_bash
def test_force_1_dumps_and_backups_are_owner_only(tmp_path):
    """(#1217) umask 077: backups/ is 700 and both dumps (source and pre-FORCE
    target) are 600 — they hold every report of the database."""
    done, repo, _log = _run_db_upgrade(tmp_path, force=True, existing="2")
    assert done.returncode == 0, done.stdout + done.stderr
    backups = repo / "backups"
    assert stat.S_IMODE(backups.stat().st_mode) == 0o700
    for pattern in ("ctiparsor-pg17-*.dump", "ctiparsor-pg18-before-force-*.dump"):
        dumps = list(backups.glob(pattern))
        assert len(dumps) == 1, pattern
        assert stat.S_IMODE(dumps[0].stat().st_mode) == 0o600, pattern


@requires_bash
def test_without_force_the_target_is_never_overwritten(tmp_path):
    """(#1217) No FORCE=1: the script still refuses, runs no pg_restore, and
    leaves no pre-FORCE dump behind."""
    done, repo, log = _run_db_upgrade(tmp_path, force=False, existing="2")
    assert done.returncode != 0
    assert "already has 2 tables" in done.stderr
    assert "FORCE=1" in done.stderr
    assert not any("pg_restore" in line for line in log)
    assert not list((repo / "backups").glob("ctiparsor-pg18-before-force-*.dump"))


@requires_bash
def test_force_1_on_an_empty_target_dumps_nothing_extra(tmp_path):
    """Control: an empty target (EXISTING=0) is restored directly, without the
    pre-FORCE dump — the backup is only for what --clean would destroy."""
    done, repo, log = _run_db_upgrade(tmp_path, force=True, existing="0")
    assert done.returncode == 0, done.stdout + done.stderr
    assert any("pg_restore" in line and "--clean" in line for line in log)
    assert not list((repo / "backups").glob("ctiparsor-pg18-before-force-*.dump"))
    assert "FORCE=1: dumping" not in done.stdout


# ── Point 4: alpine pinned by digest ──────────────────────────────────────────

def test_alpine_is_pinned_by_digest_in_the_offline_lib():
    """(#1217) ALPINE_IMAGE is alpine:latest@sha256:<64 hex>, like compose.yaml's pins."""
    text = (REPO / "scripts" / "offline_lib_docker.sh").read_text(encoding="utf-8")
    match = ALPINE_PIN_RE.search(text)
    assert match, "offline_lib_docker.sh has no ALPINE_IMAGE=alpine:latest@sha256:<digest>"
    assert len(match.group(1)) == 64


@requires_bash
def test_no_floating_alpine_pull_or_run_is_left_in_the_bundle_scripts():
    """(#1217) package_offline_docker.sh pulls and runs the pinned ALPINE_IMAGE,
    never the floating alpine:latest."""
    packager = (REPO / "scripts" / "package_offline_docker.sh").read_text(encoding="utf-8")
    assert 'docker pull "$ALPINE_IMAGE"' in packager
    assert "docker pull alpine:latest" not in packager
    assert packager.count('"$ALPINE_IMAGE" tar czf') == 2
    lib = (REPO / "scripts" / "offline_lib_docker.sh").read_text(encoding="utf-8")
    assert '"$ALPINE_IMAGE" \\\n' in lib or '"$ALPINE_IMAGE"' in lib
    # no command line uses the bare tag anymore (only comments may mention it)
    for name, text in (("package_offline_docker.sh", packager), ("offline_lib_docker.sh", lib)):
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            assert not re.search(r'(?<![\w@.-])alpine:latest(?!@sha256)', line), (name, line)


def test_no_script_uses_alpine_latest_without_its_digest():
    """(#1217) No command of scripts/*.sh names the floating alpine:latest."""
    for path in sorted((REPO / "scripts").glob("*.sh")):
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip().startswith("#"):
                continue
            assert not re.search(r'(?<![\w@.-])alpine:latest(?!@sha256)', line), (path.name, line)


def test_the_corpora_scripts_run_the_pinned_alpine():
    """(#1217) The update runs offline: like offline_docker_restore_volume, it falls
    back to the plain tag where `docker load` restored no registry digest."""
    update = (REPO / "scripts" / "update_offline_corpora.sh").read_text(encoding="utf-8")
    assert 'docker image inspect "$IMAGE" >/dev/null 2>&1 || IMAGE="${ALPINE_IMAGE%%@*}"' in update
    package = (REPO / "scripts" / "package_offline_corpora.sh").read_text(encoding="utf-8")
    assert package.count('"$ALPINE_IMAGE"') == 2


@requires_bash
def test_offline_bundle_images_lists_the_pinned_alpine(tmp_path):
    """(#1217) The bundle's image list carries the digest-pinned alpine, so the
    packager saves it (tagged to its plain name by offline_docker_save_images)
    and the target restores volumes with it."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake = bin_dir / "docker"
    fake.write_text(
        "#!/usr/bin/env bash\n"
        'case "$*" in "compose config --images"*) printf \'%s\\n\' '
        '"postgres:18-alpine@sha256:77f5" "ctiparsor:local" ;; esac\n'
        "exit 0\n",
        encoding="utf-8")
    fake.chmod(0o755)
    env = {"PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}", "HOME": str(tmp_path)}
    done = subprocess.run(
        ["bash", "-c", 'source "$1"; offline_bundle_images false false', "bash",
         str(REPO / "scripts" / "offline_lib_docker.sh")],
        cwd=REPO, env=env, capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    pin = ALPINE_PIN_RE.search((REPO / "scripts" / "offline_lib_docker.sh").read_text(encoding="utf-8"))
    assert f"alpine:latest@sha256:{pin.group(1)}" in done.stdout.splitlines()
