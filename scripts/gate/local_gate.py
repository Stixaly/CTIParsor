"""Local GATE, version 2: the CI checks a machine can run, on the exact commit, several at once.

    local_gate.py run <name> <sha> [quick|full] [--lineage L] [--force]
    local_gate.py status [--json]
    local_gate.py wait <name> [--timeout SECONDS]
    local_gate.py result <name> [--json]
    local_gate.py check-pr --base <name> --branch <name> --sha <sha> [--base-sha <sha>]
    local_gate.py cleanup

`run` submits a request and drives it in this process to the end: queue,
resources, a clone of the commit on the local disk, the steps, the results.
The results keep the files of the first GATE (summary.tsv, nonpass.txt,
sha.txt, one log per step, pytest.log) and add state.json: every time, the
resources, the plan and the origin of the result.  Exit 0 when every step
passed, 1 when one failed; 3 superseded by a newer commit of the same
lineage; 4 expired in the queue; 5 interrupted or broken; 2 refused.

Machine settings come from the environment (the local launcher sets them,
docs/validation.md lists them); nothing here names a path of one machine.

Resources, all advisory file locks (fcntl.flock), so a process that dies
releases what it held:
- the legacy lock (GATE2_LEGACY_LOCK, the lock the first GATE and the heavy
  jobs take exclusively) is held shared from admission to the end: a GATE v2
  and a GATE v1 (or a Playwright run, a model test, an image build under that
  lock) never overlap, and a waiting exclusive holder is never starved;
- pytest slots (GATE2_PYTEST_BUDGET) shared by every GATE v2 of the machine;
- two light slots (lint, types, frontend), one heavy lock (Playwright);
- a memory guard: no second GATE starts, and no heavy step starts beside
  pytest, while available memory is under its threshold.
Requests are served in submission order; a request waits at most
GATE2_MAX_WAIT seconds.  An identical request (same commit, mode, tools and
environment) waits for the running one and copies its result; a finished one
is reused for GATE2_TTL_HOURS unless --force.
"""
from __future__ import annotations

import argparse
import contextlib
import fcntl
import hashlib
import json
import math
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

TOOL_DIR = Path(__file__).resolve().parents[2]          # the tree holding scripts/gate and scripts/ci
CI_DIR = TOOL_DIR / "scripts" / "ci"
sys.path.insert(0, str(CI_DIR))
import shard_plan  # noqa: E402

SCHEMA = 1
NAME_RE = re.compile(r"^[a-z0-9-]{1,40}$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
# Lineages that are references: never superseded by a newer request.
REFERENCE_LINEAGES = ("main", "ref", "base")
STEPS_QUICK = ["deps", "ruff", "reuse", "doclinks", "mypy", "pytest", "coverage",
               "npmci", "eslint", "tsc", "vitest"]
STEPS_FULL = STEPS_QUICK + ["migration", "backup", "npmaudit", "e2e", "e2eauth"]
EXIT_OK, EXIT_KO, EXIT_REFUSED, EXIT_SUPERSEDED, EXIT_EXPIRED, EXIT_BROKEN = 0, 1, 2, 3, 4, 5
# A test refuses a temporary path with capitals (the first GATE's note): keep every path lowercase.
_ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"


# ── Settings ─────────────────────────────────────────────────────────────────

@dataclass
class Settings:
    repo: Path
    out_root: Path
    state: Path
    history: Path
    legacy_lock: Path
    pg_container: str
    pg_url: str                  # without the database name: postgresql://user:pw@host:port
    python: str                  # the interpreter the venvs are built from
    pytest_budget: int = 8
    pytest_min: int = 3
    light_slots: int = 2
    max_gates: int = 3
    mem_per_worker_mb: int = 700
    mem_reserve_mb: int = 2500
    ttl_hours: float = 24.0
    max_wait: int = 4 * 3600
    poll: float = 2.0
    github_url: str = ""

    @classmethod
    def from_env(cls) -> Settings:
        def need(key: str) -> str:
            value = os.environ.get(key, "")
            if not value:
                raise SystemExit(f"local_gate: {key} is not set (see docs/validation.md)")
            return value

        def num(key: str, default: float) -> float:
            raw = os.environ.get(key)
            if not raw:
                return default
            try:
                value = float(raw)
            except ValueError:
                raise SystemExit(f"local_gate: {key}={raw!r} is not a number") from None
            if not math.isfinite(value) or value < 0:
                raise SystemExit(f"local_gate: {key}={raw!r} must be a finite number >= 0")
            if isinstance(default, int) and value != int(value):
                raise SystemExit(f"local_gate: {key}={raw!r} must be a whole number")
            return value

        return cls(
            repo=Path(need("GATE2_REPO")), out_root=Path(need("GATE2_OUT")),
            state=Path(need("GATE2_STATE")), history=Path(need("GATE2_HISTORY")),
            legacy_lock=Path(need("GATE2_LEGACY_LOCK")), pg_container=need("GATE2_PG_CONTAINER"),
            pg_url=need("GATE2_PG_URL").rstrip("/"), python=need("GATE2_PYTHON"),
            pytest_budget=int(num("GATE2_PYTEST_BUDGET", 8)), pytest_min=int(num("GATE2_PYTEST_MIN", 3)),
            light_slots=int(num("GATE2_LIGHT_SLOTS", 2)), max_gates=int(num("GATE2_MAX_GATES", 3)),
            mem_per_worker_mb=int(num("GATE2_MEM_PER_WORKER_MB", 700)),
            mem_reserve_mb=int(num("GATE2_MEM_RESERVE_MB", 2500)),
            ttl_hours=num("GATE2_TTL_HOURS", 24.0), max_wait=int(num("GATE2_MAX_WAIT", 4 * 3600)),
            poll=num("GATE2_POLL", 2.0), github_url=os.environ.get("GATE2_GITHUB_URL", ""),
        ).checked()

    def checked(self) -> Settings:
        if not 1 <= self.pytest_min <= self.pytest_budget:
            raise SystemExit("local_gate: need 1 <= GATE2_PYTEST_MIN <= GATE2_PYTEST_BUDGET")
        if (self.light_slots < 1 or self.max_gates < 1 or self.poll <= 0 or self.mem_per_worker_mb < 1
                or self.max_wait < 1):
            raise SystemExit("local_gate: GATE2_LIGHT_SLOTS, GATE2_MAX_GATES, GATE2_POLL, "
                             "GATE2_MEM_PER_WORKER_MB and GATE2_MAX_WAIT must be positive")
        return self

    @property
    def requests(self) -> Path:
        return self.state / "requests"


# ── Small helpers ────────────────────────────────────────────────────────────

def now() -> float:
    return round(time.time(), 3)


def rand(n: int = 6) -> str:
    return "".join(secrets.choice(_ALPHABET) for _ in range(n))


def write_json(path: Path, data: dict) -> None:
    shard_plan._atomic_write(path, json.dumps(data, indent=1, sort_keys=True) + "\n")


def read_json(path: Path) -> dict | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def git(*args: str, cwd: Path | None = None, check: bool = True) -> str:
    proc = subprocess.run([*DEATHSIG, "git", "-c", "safe.directory=*", *args], cwd=cwd, capture_output=True,
                          text=True)
    if check and proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)}: {proc.stderr.strip()}")
    return proc.stdout.strip()


def pytest_want(budget: int, minimum: int, alone: bool, avail_mib: int, reserve_mib: int,
                per_worker_mib: int) -> int:
    """How many pytest workers to ask for: the whole budget alone, half of it beside other GATEs,
    never more than the available memory leaves room for beyond the reserve, never under `minimum`."""
    want = budget if alone else max(minimum, budget // 2)
    room = (avail_mib - reserve_mib) // max(1, per_worker_mib)
    return max(1, min(budget, max(minimum, min(want, room))))


def meminfo() -> tuple[int, int]:
    """(MemAvailable, swap used) in MiB."""
    values: dict[str, int] = {}
    with open("/proc/meminfo", encoding="ascii") as fh:
        for line in fh:
            key, _, rest = line.partition(":")
            values[key] = int(rest.split()[0]) // 1024
    return values.get("MemAvailable", 0), values.get("SwapTotal", 0) - values.get("SwapFree", 0)


@contextlib.contextmanager
def flocked(path: Path, mode: int = fcntl.LOCK_EX):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a+") as fh:
        fcntl.flock(fh, mode)
        try:
            yield fh
        finally:
            fcntl.flock(fh, fcntl.LOCK_UN)


def try_lock(path: Path, mode: int = fcntl.LOCK_EX):
    """An open file holding the lock, or None when someone else holds it."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fh = open(path, "a+")
    try:
        fcntl.flock(fh, mode | fcntl.LOCK_NB)
    except BlockingIOError:
        fh.close()
        return None
    return fh


def alive(settings: Settings, name: str) -> bool:
    """True while the process that owns request `name` holds its liveness lock."""
    fh = try_lock(settings.state / "alive" / f"{name}.lock")
    if fh is None:
        return True
    fh.close()
    return False


def _fd_users(path: Path) -> tuple[list[str], list[str]]:
    """(pids holding an exclusive flock on `path`, pids of `flock` commands waiting for it), from
    /proc/<pid>/fdinfo: /proc/locks does not always show locks of processes started elsewhere."""
    target = str(path.resolve())
    holders: list[str] = []
    waiters: list[str] = []
    for proc in Path("/proc").iterdir():
        if not proc.name.isdigit():
            continue
        try:
            fds = list((proc / "fd").iterdir())
        except OSError:
            continue
        for fd in fds:
            try:
                if os.readlink(fd) != target:
                    continue
                info = (proc / "fdinfo" / fd.name).read_text(encoding="ascii", errors="replace")
                comm = (proc / "comm").read_text(encoding="ascii", errors="replace").strip()
            except OSError:
                continue
            locks = [line for line in info.splitlines() if line.startswith("lock:")]
            if any(" FLOCK " in line and " WRITE " in line for line in locks):
                holders.append(proc.name)
            elif not locks and comm == "flock":
                waiters.append(proc.name)
    return holders, waiters


def _cmdline(pid: str) -> str:
    with contextlib.suppress(OSError):
        return Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ").decode(errors="replace")[:120].strip()
    return ""


def legacy_lock_state(path: Path) -> str | None:
    """Why the legacy lock cannot be shared now (held or awaited exclusively), or None."""
    try:
        inode = os.stat(path).st_ino
    except FileNotFoundError:
        return None
    holders, waiting = [], False
    with open("/proc/locks", encoding="ascii") as fh:
        for line in fh:
            parts = line.split()
            if len(parts) < 6:
                continue
            blocked = parts[1] == "->"
            fields = parts[2:] if blocked else parts[1:]
            # fields: FLOCK ADVISORY WRITE <pid> <maj:min:inode> ...
            if len(fields) < 5 or fields[0] != "FLOCK" or not fields[4].endswith(f":{inode}"):
                continue
            if fields[2] == "WRITE":
                if blocked:
                    waiting = True
                else:
                    holders.append(fields[3])
    fd_holders, fd_waiters = _fd_users(path)
    holders = holders or fd_holders
    waiting = waiting or bool(fd_waiters)
    if holders:
        return f"the legacy lock is held exclusively by pid {holders[0]} ({_cmdline(holders[0])})"
    if waiting:
        return "an exclusive holder is waiting for the legacy lock"
    probe = try_lock(path, fcntl.LOCK_SH)
    if probe is None:
        return "the legacy lock is held exclusively (by a process not visible from here)"
    probe.close()
    return None


def wait_lock(path: Path, mode: int, stopping) -> Any:
    """Block until the lock is taken (an open file) or `stopping()` turns true (None)."""
    while not stopping():
        fh = try_lock(path, mode)
        if fh is not None:
            return fh
        time.sleep(0.5)
    return None


def own_leftovers(work: Path) -> list[int]:
    """Processes still running in a dead run's work directory: every step of a GATE runs with its
    working directory in one of the run's clones.  A process that only names the directory in its
    command line (a `tail`, an `ls`) is not one of them and is left alone."""
    found = []
    mark = str(work)
    for proc in Path("/proc").iterdir():
        if not proc.name.isdigit() or int(proc.name) == os.getpid():
            continue
        try:
            cwd = os.readlink(proc / "cwd")
        except OSError:
            continue
        if cwd == mark or cwd.startswith(mark + "/"):
            found.append(int(proc.name))
    return found


def pg_exec(settings: Settings, sql: str) -> int:
    """Run one statement in the GATE's PostgreSQL container; its exit code (non-zero: not done)."""
    try:
        return subprocess.run([*DEATHSIG, "docker", "exec", settings.pg_container, "psql", "-U", "ctiparsor",
                               "-d", "ctiparsor", "-v", "ON_ERROR_STOP=1", "-qAtc", sql],
                              capture_output=True, timeout=600).returncode
    except (OSError, subprocess.TimeoutExpired):
        return 1


def stop_pids(pids: list[int]) -> None:
    for pid in pids:
        with contextlib.suppress(OSError):
            os.kill(pid, signal.SIGTERM)
    deadline = time.monotonic() + 15
    while pids and time.monotonic() < deadline:
        pids = [p for p in pids if Path(f"/proc/{p}").exists()]
        time.sleep(0.5)
    for pid in pids:
        with contextlib.suppress(OSError):
            os.kill(pid, signal.SIGKILL)


# Every child is started through setpriv: it gets SIGTERM if the GATE process dies (even by SIGKILL),
# instead of running on with its clone and databases gone.
DEATHSIG = ["setpriv", "--pdeathsig", "TERM", "--"] if shutil.which("setpriv") else []


def tool_hash() -> str:
    """The code a result depends on: this file and the shard plan and plugin."""
    h = hashlib.sha256()
    for path in [Path(__file__).resolve(), *sorted(CI_DIR.glob("*.py"))]:
        h.update(path.name.encode() + b"\0" + path.read_bytes())
    return h.hexdigest()


# ── Requests and the queue ───────────────────────────────────────────────────

def lineage_of(name: str) -> str:
    m = re.match(r"^(.*?)-[0-9a-f]{7,12}$", name)
    return m.group(1) if m else name


def all_requests(settings: Settings) -> list[dict]:
    out = []
    for path in sorted(settings.requests.glob("*.json")):
        data = read_json(path)
        if data:
            out.append(data)
    return out


def save_request(settings: Settings, req: dict) -> None:
    write_json(settings.requests / f"{req['name']}.json", req)
    out = settings.out_root / req["name"]
    if out.is_dir():
        write_json(out / "state.json", req)


def effective_status(settings: Settings, req: dict) -> str:
    status = req.get("status", "?")
    if status in ("queued", "running", "attached") and not alive(settings, req["name"]):
        return "crashed"
    return status


def queue_view(settings: Settings) -> list[dict]:
    """Live queued requests in submission order."""
    reqs = [r for r in all_requests(settings) if effective_status(settings, r) == "queued"]
    return sorted(reqs, key=lambda r: (r.get("submitted_at", 0), r["name"]))


def running_view(settings: Settings) -> list[dict]:
    return [r for r in all_requests(settings) if effective_status(settings, r) == "running"]


# ── The environment key: what a result depends on besides the commit ────────

def environment_key(settings: Settings, mirror: Path, sha: str, mode: str) -> dict:
    def tool_version(cmd: list[str]) -> str:
        try:
            return subprocess.run(cmd, capture_output=True, text=True, timeout=30).stdout.strip()
        except (OSError, subprocess.TimeoutExpired):
            return "?"

    def blob_sha(path: str) -> str:
        return git("rev-parse", f"{sha}:{path}", cwd=mirror, check=False) or "?"

    key = {
        "schema": SCHEMA, "sha": sha, "mode": mode, "tool": tool_hash(),
        "python": tool_version([settings.python, "-VV"]), "node": tool_version(["node", "-v"]),
        "npm": tool_version(["npm", "-v"]),
        "pg_image": tool_version(["docker", "inspect", "-f", "{{.Image}}", settings.pg_container]),
        "ci_lock": blob_sha("requirements/requirements-ci.lock.txt"),
        "frontend_lock": blob_sha("frontend/package-lock.json"),
    }
    if mode == "full":
        tags = git("tag", "-l", "v*", cwd=mirror).split()
        tags = sorted((t for t in tags if re.match(r"^v\d+\.\d+\.\d+$", t)),
                      key=lambda t: tuple(int(x) for x in t[1:].split(".")))
        key["release_tag"] = tags[-1] if tags else ""
        key["merge_base"] = git("merge-base", sha, "refs/remotes/origin/main", cwd=mirror, check=False)
    key["id"] = hashlib.sha256(json.dumps(key, sort_keys=True).encode()).hexdigest()[:16]
    return key


def update_mirror(settings: Settings) -> Path:
    mirror = settings.state / "mirror.git"
    with flocked(settings.state / "mirror.lock"):
        if not (mirror / "HEAD").exists():
            shutil.rmtree(mirror, ignore_errors=True)
            git("init", "-q", "--bare", str(mirror))
        git("fetch", "-q", "--prune", "--no-tags", str(settings.repo),
            "+refs/heads/*:refs/heads/*", "+refs/remotes/origin/*:refs/remotes/origin/*",
            "+refs/tags/*:refs/tags/*", cwd=mirror)
    return mirror


# ── Steps ────────────────────────────────────────────────────────────────────

@dataclass
class Gate:
    settings: Settings
    req: dict
    work: Path = field(default=Path())
    src: Path = field(default=Path())
    tsrc: Path = field(default=Path())                     # the clone pytest runs in
    out: Path = field(default=Path())
    venv: Path = field(default=Path())
    db: str = ""
    results: dict = field(default_factory=dict)          # label -> (rc, seconds)
    procs: set = field(default_factory=set)
    lock: threading.Lock = field(default_factory=threading.Lock)
    stopping: bool = False
    events: dict = field(default_factory=dict)

    # state ------------------------------------------------------------------
    def mark(self, **changes) -> None:
        with self.lock:
            self.req.update(changes)
            save_request(self.settings, self.req)

    def step_times(self, label: str, **values) -> None:
        with self.lock:
            self.req.setdefault("steps", {}).setdefault(label, {}).update(values)
            save_request(self.settings, self.req)

    # processes --------------------------------------------------------------
    def clean_env(self, **extra: str) -> dict:
        env = {
            "HOME": os.environ.get("HOME", "/tmp"), "USER": os.environ.get("USER", "user"),
            "LANG": "C.UTF-8", "CI": "true", "TMPDIR": str(self.work / "tmp"),
            "PATH": f"{self.venv}/bin:/usr/local/bin:/usr/bin:/bin",
        }
        env.update(extra)
        return env

    def call(self, args: list[str], log: Path, env: dict, cwd: Path | None = None) -> int:
        if self.stopping:
            return 130
        with log.open("ab") as fh:
            proc = subprocess.Popen([*DEATHSIG, *args], cwd=cwd or self.src, env=env, stdout=fh,
                                    stderr=subprocess.STDOUT, start_new_session=True)
            with self.lock:
                self.procs.add(proc)
            try:
                return proc.wait()
            finally:
                with self.lock:
                    self.procs.discard(proc)

    def step(self, label: str, args: list[str], cwd: Path | None = None, **env: str) -> int:
        log = self.out / f"{label}.log"
        log.unlink(missing_ok=True)
        t0 = time.monotonic()
        self.step_times(label, start=now())
        rc = self.call(args, log, self.clean_env(**env), cwd=cwd)
        self.record(label, rc, time.monotonic() - t0)
        return rc

    def record(self, label: str, rc: int, seconds: float) -> None:
        with self.lock:
            self.results[label] = (rc, int(round(seconds)))
        self.step_times(label, end=now(), rc=rc, seconds=round(seconds, 1))

    def test_env(self, url: str, **extra: str) -> dict:
        return dict(SKIP_HEAVY_MODELS="1", ANTHROPIC_API_KEY="test-key-not-used", LLM_PROVIDER="anthropic",
                    CTIPARSOR_TEST_DATABASE_URL=url, CTIPARSOR_REQUIRE_TEST_DEPS="1", **extra)

    def url(self, db: str) -> str:
        return f"{self.settings.pg_url}/{db}"

    def psql(self, sql: str) -> int:
        return pg_exec(self.settings, sql)

    # preparation ------------------------------------------------------------
    def prepare(self, mirror: Path) -> None:
        s = self.settings
        name = self.req["name"]
        self.out = s.out_root / name
        self.out.mkdir(parents=True, exist_ok=True)
        for old in self.out.iterdir():
            if old.is_file():
                old.unlink()
        save_request(s, self.req)
        self.work = s.state / "work" / f"{name}.{rand()}"
        (self.work / "tmp").mkdir(parents=True)
        self.mark(work=str(self.work))
        t0 = time.monotonic()
        # Two clones: `src` for the lint, UI and database steps, `tests` for pytest alone, so that
        # pytest never sees the frontend/dist the browser steps build (as in v1 and in CI).
        self.src = self.clone(mirror, self.work / "src")
        self.tsrc = self.clone(mirror, self.work / "tests")
        self.mark(prep={"clone_s": round(time.monotonic() - t0, 1)})
        self.db = "gate2_" + name.replace("-", "_")
        self.psql(f"DROP DATABASE IF EXISTS {self.db} WITH (FORCE)")
        if self.psql(f"CREATE DATABASE {self.db}") != 0:
            raise RuntimeError(f"cannot create database {self.db}")

    def clone(self, mirror: Path, dest: Path) -> Path:
        s = self.settings
        git("clone", "-q", "--local", "--no-checkout", str(mirror), str(dest))
        git("checkout", "-q", "--detach", self.req["sha"], cwd=dest)
        if git("rev-parse", "HEAD", cwd=dest) != self.req["sha"]:
            raise RuntimeError("the clone is not at the requested commit")
        # origin/main of the clone: GitHub's main as the source repository last fetched it.
        main = git("rev-parse", "-q", "--verify", "refs/remotes/origin/main", cwd=mirror, check=False)
        if main:
            git("update-ref", "refs/remotes/origin/main", main, cwd=dest)
        if s.github_url:
            git("remote", "set-url", "origin", s.github_url, cwd=dest)
        return dest

    @contextlib.contextmanager
    def quiet_cpu(self, label: str):
        """A timing-sensitive step (vitest, Playwright) runs while no GATE of the machine runs pytest,
        one at a time; a GATE does not start pytest while such a step waits (no starvation)."""
        self.mark(quiet={"state": "waiting", "step": label}, waiting_for=f"{label}: waiting until no pytest runs")
        fh = wait_lock(self.settings.state / "quiet.lock", fcntl.LOCK_EX, lambda: self.stopping)
        if fh is None:
            raise RuntimeError(f"stopped while {label} waited for the CPU")
        try:
            self.mark(quiet={"state": "running", "step": label}, waiting_for=None)
            yield
        finally:
            fh.close()
            self.mark(quiet=None)

    def ensure_venv(self) -> int:
        """The venv of this commit's CI lock, built once per lock and interpreter, then only read."""
        s = self.settings
        lock_id = self.req["key"]["ci_lock"][:16]
        py_id = hashlib.sha256(self.req["key"]["python"].encode()).hexdigest()[:8]
        self.venv = s.state / "venvs" / f"{lock_id}-{py_id}"
        log = self.out / "deps.log"
        t0 = time.monotonic()
        self.step_times("deps", start=now())
        rc = 0
        with flocked(s.state / "venvs" / f"{lock_id}-{py_id}.lock"):
            if not (self.venv / ".complete").is_file():
                shutil.rmtree(self.venv, ignore_errors=True)
                env = {"HOME": os.environ.get("HOME", "/tmp"), "PATH": "/usr/local/bin:/usr/bin:/bin",
                       "LANG": "C.UTF-8"}
                rc = self.call([s.python, "-m", "venv", str(self.venv)], log, env)
                if rc == 0:
                    rc = self.call([str(self.venv / "bin" / "pip"), "install", "-q", "--require-hashes",
                                    "--no-deps", "-r", "requirements/requirements-ci.lock.txt"], log, env)
                if rc == 0:
                    (self.venv / ".complete").write_text(self.req["key"]["ci_lock"], encoding="utf-8")
            else:
                log.write_text(f"venv {self.venv} reused\n", encoding="utf-8")
        self.record("deps", rc, time.monotonic() - t0)
        return rc

    # lanes ------------------------------------------------------------------
    def lane_light(self) -> None:
        s = self.settings
        try:
            with self.slot("light", s.light_slots):
                self.inventory()
                self.step("ruff", ["ruff", "check", "."])
                self.step("reuse", ["reuse", "lint"])
                self.step("doclinks", ["python", "scripts/check_doc_links.py"])
                self.step("mypy", ["mypy"])
                self.step("npmci", ["npm", "--prefix", "frontend", "ci", "--no-audit", "--no-fund"])
                self.events["npmci"].set()
                self.step("eslint", ["npm", "--prefix", "frontend", "run", "lint"])
                self.step("tsc", ["npm", "--prefix", "frontend", "run", "typecheck"])
                if self.req["mode"] == "full":
                    self.step("npmaudit", ["npm", "--prefix", "frontend", "audit", "--omit=dev",
                                           "--audit-level=high"])
            # Time budgets and timeouts in the UI tests: never beside pytest (measured: they fail there).
            with self.quiet_cpu("vitest"):
                self.step("vitest", ["npm", "--prefix", "frontend", "test"])
        finally:
            # Whatever happened, nobody waits forever on this lane: a step that did not run has no
            # result, and a step without a result is KO in summary.tsv.
            for name in ("inventory", "npmci", "light"):
                self.events[name].set()

    def inventory(self) -> None:
        log = self.out / "inventory.log"
        env = self.clean_env(**self.test_env(self.url(self.db), PYTHONPATH=str(CI_DIR),
                                             CTIPARSOR_SHARD_REPORT=str(self.work / "inventory.json")))
        t0 = time.monotonic()
        rc = self.call(["pytest", "--collect-only", "-q", "-p", "pytest_shard_report", "-p", "no:cacheprovider"],
                       log, env, cwd=self.tsrc)
        self.mark(inventory={"rc": rc, "seconds": round(time.monotonic() - t0, 1)})
        self.events["inventory"].set()

    def lane_heavy(self) -> None:
        s = self.settings
        key = self.req["key"]
        url = self.url(self.db)
        self.step("migration", ["python", "scripts/check_migration_from.py", key.get("release_tag", ""),
                                key.get("merge_base", "")], CTIPARSOR_TEST_DATABASE_URL=url)
        cid = subprocess.run(["docker", "inspect", "-f", "{{.Id}}", s.pg_container],
                             capture_output=True, text=True).stdout.strip()
        self.step("backup", ["python", "scripts/check_backup_restore.py"],
                  CTIPARSOR_TEST_DATABASE_URL=url, CTIPARSOR_TEST_PG_CONTAINER=cid)
        self.events["npmci"].wait()
        # Playwright builds the UI and runs the API and Chromium, with timeouts: one at a time on the
        # machine (heavy lock), and never beside pytest (quiet CPU; measured: it fails there).
        self.mark(waiting_for="the heavy lock (Playwright)")
        heavy = wait_lock(s.state / "heavy.lock", fcntl.LOCK_EX, lambda: self.stopping)
        if heavy is None:
            return
        try:
            with self.quiet_cpu("e2e"):
                self.step("e2e", ["bash", "scripts/check_browser_e2e.sh"], CTIPARSOR_TEST_DATABASE_URL=url)
                self.step("e2eauth", ["bash", "scripts/check_browser_e2e.sh", "--no-build", "--auth", "local"],
                          CTIPARSOR_TEST_DATABASE_URL=url)
        finally:
            heavy.close()

    @contextlib.contextmanager
    def slot(self, kind: str, count: int):
        """One slot of `kind`, the first free one (waiting while none is)."""
        while not self.stopping:
            for k in range(count):
                fh = try_lock(self.settings.state / "slots" / f"{kind}.{k}.lock")
                if fh is not None:
                    try:
                        yield k
                    finally:
                        fh.close()
                    return
            time.sleep(self.settings.poll)
        raise RuntimeError(f"stopped while waiting for a {kind} slot")

    def pytest_slots(self) -> list:
        """The pytest slots, for one GATE of the machine at a time, in admission order.

        Measured (#1821): two GATEs running pytest at once took as long as running them one after
        the other, and failed tests that use the machine's shared OpenCTI and medallion services.
        So pytest is exclusive; the other lanes of every GATE still overlap it."""
        s = self.settings
        t0 = time.monotonic()
        while not self.stopping:
            with flocked(s.state / "registry.lock"):
                others = [r for r in running_view(s) if r["name"] != self.req["name"]]
                busy = [r for r in others if r.get("pytest", {}).get("state") == "running"]
                waiting = [r for r in others if r.get("pytest", {}).get("state") == "waiting"
                           and r.get("admitted_at", 0) < self.req.get("admitted_at", 0)]
                want = pytest_want(s.pytest_budget, s.pytest_min, True,
                                   meminfo()[0], s.mem_reserve_mb, s.mem_per_worker_mb)
                held: list[Any] = []
                quiet_waiter = next((r["name"] for r in running_view(s)
                                     if (r.get("quiet") or {}).get("state") == "waiting"), None)
                if quiet_waiter:
                    self.mark(pytest={"state": "waiting"},
                              waiting_for=f"pytest: {quiet_waiter} waits for a quiet CPU")
                elif busy:
                    self.mark(pytest={"state": "waiting"},
                              waiting_for=f"pytest: one GATE at a time, {busy[0]['name']} runs it")
                elif not waiting:
                    for k in range(s.pytest_budget):
                        if len(held) >= want:
                            break
                        fh = try_lock(s.state / "slots" / f"pytest.{k}.lock")
                        if fh is not None:
                            held.append(fh)
                    if len(held) >= min(want, s.pytest_min):
                        self.mark(pytest={"state": "running", "workers": len(held),
                                          "slot_wait_s": round(time.monotonic() - t0, 1)})
                        return held
                for fh in held:
                    fh.close()
                if not quiet_waiter and not busy:
                    self.mark(pytest={"state": "waiting"},
                              waiting_for=f"pytest slots ({len(busy)} GATE running pytest)")
            time.sleep(s.poll)
        return []

    def lane_pytest(self) -> None:
        s = self.settings
        label = "pytest"
        held = self.pytest_slots()
        if held:
            quiet = wait_lock(s.state / "quiet.lock", fcntl.LOCK_SH, lambda: self.stopping)
            if quiet is None:
                for fh_ in held:
                    fh_.close()
                held = []
            else:
                held.append(quiet)          # released with the slots, when the workers are done
        t0 = time.monotonic()
        self.step_times(label, start=now())
        self.mark(waiting_for=None)
        log = self.out / "pytest.log"
        log.unlink(missing_ok=True)
        n = max(0, len(held) - 1)           # the last one is the quiet lock
        try:
            if n == 0:
                self.record(label, 130, 0)
                return
            plan_path = self.work / "plan.json"
            plan = shard_plan.make_plan(self.tsrc, n, s.history if s.history.is_file() else None)
            shard_plan._atomic_write(plan_path, json.dumps(plan, sort_keys=True))
            self.mark(plan={"sha256": plan["sha256"], "shards": n, "files": plan["files"],
                            "timed_files": plan["timed_files"], "expected_cost": plan["expected_cost"]})
            reports = self.work / "reports"
            reports.mkdir()
            runs: list[tuple[int, int, float]] = []
            threads: list[threading.Thread] = []
            for i in range(n):            # a fresh database per worker, or no shard at all
                db = f"{self.db}_w{i}"
                if self.psql(f"DROP DATABASE IF EXISTS {db} WITH (FORCE)") != 0 \
                        or self.psql(f"CREATE DATABASE {db}") != 0:
                    with log.open("a", encoding="utf-8") as fh:
                        fh.write(f"local_gate: cannot recreate database {db}: no shard started\n")
                    self.record(label, 1, time.monotonic() - t0)
                    return
            for i in range(n):
                db = f"{self.db}_w{i}"
                env = self.clean_env(**self.test_env(
                    self.url(db), PYTHONPATH=str(CI_DIR), COVERAGE_FILE=f".coverage.w{i}",
                    CTIPARSOR_SHARD_REPORT=str(reports / f"shard-{i}.json"), CTIPARSOR_SHARD_INDEX=str(i),
                    CTIPARSOR_SHARD_PLAN=plan["sha256"]))
                wlog = self.out / f"pytest-w{i}.log"
                wlog.unlink(missing_ok=True)
                args = ["pytest", "-v", "-rs", "-p", "pytest_shard_report", "--cov", "--cov-report=",
                        "--cov-fail-under=0", "-p", "no:cacheprovider", f"--basetemp={self.work}/bt-w{i}",
                        f"--junitxml={self.work}/junit-w{i}.xml", *plan["groups"][i]]
                th = threading.Thread(target=lambda a=args, lg=wlog, e=env, k=i: runs.append(
                    (k, self.call(a, lg, e, cwd=self.tsrc), time.monotonic() - t0)))
                th.start()
                threads.append(th)
            for th in threads:
                th.join()
            done = sorted(runs)
            shard_s = {k: round(sec, 1) for k, _, sec in done}
            with log.open("w", encoding="utf-8") as fh:
                for k, rc, _ in done:
                    text = (self.out / f"pytest-w{k}.log").read_text(encoding="utf-8", errors="replace")
                    fh.write(f"##### w{k} : {len(plan['groups'][k])} fichiers, code {rc}\n{text}\n")
            for fh_ in held:
                fh_.close()
            held = []
            self.mark(pytest={"state": "done", "workers": n, "shard_seconds": shard_s,
                              "slowest_s": max(shard_s.values()) if shard_s else None,
                              "slot_wait_s": self.req.get("pytest", {}).get("slot_wait_s")})
            self.events["pytest"].set()
            self.events["inventory"].wait()
            inv = self.work / "inventory.json"
            code, problems, line = shard_plan.verify(plan, reports, inv)
            ok = code == 0 and all(rc == 0 for _, rc, _ in done)
            if code != 2:
                junits = [p for p in (self.work / f"junit-w{i}.xml" for i in range(n)) if p.is_file()]
                timings = shard_plan.junit_timings(plan, junits)
                shard_plan.write_timings(self.out / "timings.tsv", timings)
                shard_plan.merge_timings(s.history, timings, 0.5)
            collected = sum(len((read_json(p) or {}).get("collected") or []) for p in reports.glob("*.json"))
            inventory = len((read_json(inv) or {}).get("collected") or [])
            self.mark(tests={"collected": collected, "inventory": inventory, "verify_code": code,
                             "problems": problems[:20], "summary": line})
            with log.open("a", encoding="utf-8") as fh:
                for p in problems:
                    fh.write(f"shard_plan: {p}\n")
            env = self.clean_env()
            for cmd in (["coverage", "combine", "-q"], ["coverage", "report", "--show-missing", "--skip-covered"],
                        ["coverage", "xml", "-q"]):
                ok &= self.call(cmd, log, env, cwd=self.tsrc) == 0
            with log.open("a", encoding="utf-8") as fh:
                fh.write(f"{line}\n")
            self.record(label, 0 if ok else 1, time.monotonic() - t0)
            self.step("coverage", ["python", "scripts/check_coverage.py"], cwd=self.tsrc)
        finally:
            for fh_ in held:
                fh_.close()
            self.events["pytest"].set()

    # whole run --------------------------------------------------------------
    def execute(self, mirror: Path) -> int:
        s = self.settings
        for name in ("npmci", "light", "pytest", "inventory"):
            self.events[name] = threading.Event()
        sampler = threading.Thread(target=self.sample, daemon=True)
        sampler.start()
        try:
            self.prepare(mirror)
            if self.ensure_venv() != 0:
                self.events["npmci"].set()
                self.finish()
                return EXIT_KO
            lanes = [threading.Thread(target=self.lane_light), threading.Thread(target=self.lane_pytest)]
            if self.req["mode"] == "full":
                lanes.append(threading.Thread(target=self.lane_heavy))
            for th in lanes:
                th.start()
            for th in lanes:
                th.join()
            return self.finish()
        finally:
            self.stopping = True
            if self.cleanup():
                self.mark(cleaned_at=now())     # else `cleanup` finishes the job later
            sampler.join(timeout=s.poll * 3)

    def sample(self) -> None:
        low, high = None, 0
        while not self.stopping:
            avail, swap = meminfo()
            low = avail if low is None else min(low, avail)
            high = max(high, swap)
            with self.lock:
                self.req["resources"] = {"min_mem_available_mib": low, "max_swap_used_mib": high,
                                         "pytest_workers": self.req.get("pytest", {}).get("workers")}
            time.sleep(5)

    def finish(self) -> int:
        labels = STEPS_FULL if self.req["mode"] == "full" else STEPS_QUICK
        lines = []
        for label in labels:
            rc, sec = self.results.get(label, (None, 0))
            state = "OK" if rc == 0 else f"KO({rc if rc is not None else 'absent'})"
            lines.append(f"{label}\t{state}\t{sec}s\n")
        (self.out / "summary.tsv").write_text("".join(lines), encoding="utf-8")
        write_nonpass(self.out)
        (self.out / "sha.txt").write_text(self.req["sha"] + "\n", encoding="utf-8")
        ko = [line.split("\t")[0] for line in lines if "\tKO(" in line]
        code = EXIT_KO if ko else EXIT_OK
        self.mark(status="done", finished_at=now(), exit_code=code, ko=ko, waiting_for=None)
        return code

    def cleanup(self) -> bool:
        """Stop this GATE's children, drop its databases, remove its clones; True when all of it went."""
        with self.lock:
            procs = list(self.procs)
        for proc in procs:                      # only this GATE's own children
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(proc.pid, signal.SIGTERM)
        deadline = time.monotonic() + 20
        for proc in procs:                      # then, past 20 s, the same groups only
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=max(0.1, deadline - time.monotonic()))
            if proc.poll() is None:
                with contextlib.suppress(ProcessLookupError, PermissionError):
                    os.killpg(proc.pid, signal.SIGKILL)
                with contextlib.suppress(subprocess.TimeoutExpired):
                    proc.wait(timeout=5)
        ok = True
        if self.db:
            for i in range(self.settings.pytest_budget):
                ok &= self.psql(f"DROP DATABASE IF EXISTS {self.db}_w{i} WITH (FORCE)") == 0
            ok &= self.psql(f"DROP DATABASE IF EXISTS {self.db} WITH (FORCE)") == 0
        if self.work != Path() and self.work.is_dir():
            shutil.rmtree(self.work, ignore_errors=True)
            ok &= not self.work.exists()
        return ok


def write_nonpass(out: Path) -> None:
    """nonpass.txt exactly as the first GATE derives it from pytest.log."""
    # The same pipeline, in the caller's locale as there: `comm` compares the two files line by line.
    script = (
        "grep -aE '(FAILED|ERROR|SKIPPED)' \"$1/pytest.log\" | sed -E 's/ +\\[ *[0-9]+%\\]//' "
        "| awk 'match($0, /^SKIPPED \\[[0-9]+\\]/) { k = substr($0, RLENGTH + 1); "
        "n[k] += substr($0, 10, RLENGTH - 10); next }"
        " { print } END { for (k in n) print \"SKIPPED [\" n[k] \"]\" k }' | sort -u > \"$1/nonpass.txt\"")
    if not (out / "pytest.log").is_file():
        (out / "pytest.log").write_text("", encoding="utf-8")
    subprocess.run(["bash", "-c", script, "nonpass", str(out)], check=False)


# ── Commands ─────────────────────────────────────────────────────────────────

def copy_result(settings: Settings, source: dict, req: dict) -> int:
    """Give request `req` the finished result of `source` (same key)."""
    src = settings.out_root / source["name"]
    dst = settings.out_root / req["name"]
    if src.resolve() != dst.resolve():
        dst.mkdir(parents=True, exist_ok=True)
        for f in src.iterdir():
            if f.is_file() and f.name != "state.json":
                shutil.copy2(f, dst / f.name)
    for k in ("steps", "pytest", "plan", "tests", "resources", "inventory", "prep", "ko", "exit_code",
              "finished_at"):
        if k in source:
            req[k] = source[k]
    req.update(status="done", origin={"reused": source["name"], "finished_at": source.get("finished_at")},
               waiting_for=None)
    save_request(settings, req)
    return int(source.get("exit_code", EXIT_BROKEN))


def cmd_run(settings: Settings, args: argparse.Namespace) -> int:
    name, sha, mode = args.name, args.sha, args.mode
    if not NAME_RE.match(name) or not SHA_RE.match(sha) or mode not in ("quick", "full"):
        print("local_gate: name [a-z0-9-]{1,40}, full sha, quick|full", file=sys.stderr)
        return EXIT_REFUSED
    for d in ("requests", "alive", "slots", "work", "venvs"):
        (settings.state / d).mkdir(parents=True, exist_ok=True)
    liveness = try_lock(settings.state / "alive" / f"{name}.lock")
    if liveness is None:
        print(f"local_gate: a live request named {name} exists; use another name or `wait {name}`",
              file=sys.stderr)
        return EXIT_REFUSED
    mirror = update_mirror(settings)
    if git("cat-file", "-t", sha, cwd=mirror, check=False) != "commit":
        # A commit no branch names yet (a detached worktree): ask for it by id.
        with flocked(settings.state / "mirror.lock"):
            git("fetch", "-q", "--no-tags", str(settings.repo), sha, cwd=mirror, check=False)
    if git("cat-file", "-t", sha, cwd=mirror, check=False) != "commit":
        print(f"local_gate: {sha} is not a commit of {settings.repo}", file=sys.stderr)
        return EXIT_REFUSED
    key = environment_key(settings, mirror, sha, mode)
    lineage = args.lineage or lineage_of(name)
    previous = read_json(settings.requests / f"{name}.json")
    if (previous and not args.force and previous.get("status") == "done"
            and previous.get("key", {}).get("id") == key["id"]
            and previous.get("exit_code") in (EXIT_OK, EXIT_KO)
            and time.time() - previous.get("finished_at", 0) < settings.ttl_hours * 3600
            and all((settings.out_root / name / f).is_file()
                    for f in ("summary.tsv", "sha.txt", "nonpass.txt", "state.json"))):
        print(f"local_gate: {name} already ran this commit with these tools and environment "
              f"(--force runs it again)")
        print((settings.out_root / name / "summary.tsv").read_text(encoding="utf-8"), end="")
        return int(previous["exit_code"])
    req = {"schema": SCHEMA, "name": name, "sha": sha, "mode": mode, "lineage": lineage, "key": key,
           "status": "queued", "submitted_at": now(), "pid": os.getpid(), "origin": {"run": True},
           "gate_version": 2, "tool_dir": str(TOOL_DIR)}
    twin = None
    with flocked(settings.state / "registry.lock"):
        for other in all_requests(settings):
            if other["name"] == name:
                continue
            status = effective_status(settings, other)
            same = other.get("key", {}).get("id") == key["id"]
            fresh = time.time() - other.get("finished_at", 0) < settings.ttl_hours * 3600
            if same and not args.force and (status in ("queued", "running", "attached")
                                            or (status == "done" and fresh and other.get("origin", {}).get("run")
                                                and other.get("exit_code") in (EXIT_OK, EXIT_KO))):
                twin = other
            if (status == "queued" and other.get("lineage") == lineage and other["sha"] != sha
                    and not lineage.startswith(REFERENCE_LINEAGES)):
                other.update(status="superseded", superseded_by=name, finished_at=now())
                save_request(settings, other)
        if twin is not None:
            req.update(status="attached", attached_to=twin["name"])
        save_request(settings, req)

    if twin is not None:
        print(f"local_gate: same commit, mode, tools and environment as {twin['name']}: using its result")
        while True:
            other = read_json(settings.requests / f"{twin['name']}.json") or {}
            status = effective_status(settings, other)
            if status == "done" and other.get("exit_code") in (EXIT_OK, EXIT_KO):
                return copy_result(settings, other, req)
            if status not in ("queued", "running", "attached"):
                req.update(status="broken", reason=f"{twin['name']} ended {status}")
                save_request(settings, req)
                return EXIT_BROKEN
            time.sleep(settings.poll)

    # Queue: served in submission order, one admission at a time.
    legacy = None
    try:
        while True:
            mine = read_json(settings.requests / f"{name}.json") or req
            if mine.get("status") == "superseded":
                print(f"local_gate: superseded by {mine.get('superseded_by')}")
                return EXIT_SUPERSEDED
            waited = time.time() - req["submitted_at"]
            if waited > settings.max_wait:
                req.update(status="expired", finished_at=now(), waiting_for=None)
                save_request(settings, req)
                return EXIT_EXPIRED
            reason = None
            with flocked(settings.state / "registry.lock"):
                queue = queue_view(settings)
                position = next((i for i, r in enumerate(queue) if r["name"] == name), 0)
                running = running_view(settings)
                avail, _ = meminfo()
                if position > 0:
                    reason = f"position {position + 1} in the queue, behind {queue[0]['name']}"
                elif len(running) >= settings.max_gates:
                    reason = f"{len(running)} GATE running (at most {settings.max_gates})"
                elif running and avail < settings.mem_reserve_mb + settings.pytest_min * settings.mem_per_worker_mb:
                    reason = f"memory: {avail} MiB available; one GATE at a time until it frees"
                else:
                    reason = legacy_lock_state(settings.legacy_lock)
                    if reason is None:
                        legacy = try_lock(settings.legacy_lock, fcntl.LOCK_SH)
                        if legacy is None:
                            reason = "the legacy lock is held"
                if reason is None:
                    req.update(status="running", admitted_at=now(), waiting_for=None,
                               queue_wait_s=round(time.time() - req["submitted_at"], 1))
                    save_request(settings, req)
                    break
                req.update(waiting_for=reason, position=position + 1)
                save_request(settings, req)
            time.sleep(settings.poll)

        gate = Gate(settings, req)

        def stop(signum, _frame):
            gate.stopping = True
            raise KeyboardInterrupt

        for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            signal.signal(sig, stop)
        try:
            code = gate.execute(mirror)
        except KeyboardInterrupt:
            req.update(status="interrupted", finished_at=now(), exit_code=EXIT_BROKEN)
            save_request(settings, req)
            return EXIT_BROKEN
        except Exception as exc:  # noqa: BLE001 - a broken run is reported, never a pass
            req.update(status="broken", finished_at=now(), exit_code=EXIT_BROKEN, reason=repr(exc)[:500])
            save_request(settings, req)
            print(f"local_gate: {exc!r}", file=sys.stderr)
            return EXIT_BROKEN
        print((settings.out_root / name / "summary.tsv").read_text(encoding="utf-8"), end="")
        return code
    finally:
        if legacy is not None:
            legacy.close()
        liveness.close()


def describe(settings: Settings, req: dict) -> dict:
    status = effective_status(settings, req)
    t = time.time()
    since = req.get("submitted_at", t)
    waited = round((req.get("admitted_at") or t) - since) if status != "done" else req.get("queue_wait_s")
    elapsed = round(t - req["admitted_at"]) if status == "running" and req.get("admitted_at") else None
    return {"name": req["name"], "sha": req["sha"][:12], "mode": req["mode"], "status": status,
            "lineage": req.get("lineage"), "position": req.get("position") if status == "queued" else None,
            "waiting_for": req.get("waiting_for") if status in ("queued", "running") else None,
            "waited_s": waited, "elapsed_s": elapsed, "exit_code": req.get("exit_code"),
            "origin": req.get("origin"), "workers": req.get("pytest", {}).get("workers")}


def cmd_status(settings: Settings, args: argparse.Namespace) -> int:
    rows = [describe(settings, r) for r in all_requests(settings)]
    active = [r for r in rows if r["status"] in ("queued", "running", "attached")]
    recent = sorted((r for r in rows if r not in active), key=lambda r: r["name"])[-10:]
    avail, swap = meminfo()
    data = {"active": active, "recent": recent, "mem_available_mib": avail, "swap_used_mib": swap,
            "legacy_lock": legacy_lock_state(settings.legacy_lock)}
    if args.json:
        print(json.dumps(data, indent=1))
        return 0
    print(f"memory available {avail} MiB, swap used {swap} MiB; legacy lock: {data['legacy_lock'] or 'free or shared'}")
    for r in active + recent:
        extra = r["waiting_for"] or (f"exit {r['exit_code']}" if r["exit_code"] is not None else "")
        print(f"{r['status']:<11} {r['name']:<28} {r['sha']} {r['mode']:<5} waited {r['waited_s']}s "
              f"{'pos ' + str(r['position']) if r['position'] else ''} {extra}")
    return 0


def cmd_wait(settings: Settings, args: argparse.Namespace) -> int:
    deadline = time.time() + args.timeout
    while time.time() < deadline:
        req = read_json(settings.requests / f"{args.name}.json")
        if req is None:
            print(f"local_gate: no request named {args.name}", file=sys.stderr)
            return EXIT_REFUSED
        status = effective_status(settings, req)
        if status not in ("queued", "running", "attached"):
            return cmd_result(settings, args)
        time.sleep(settings.poll)
    return EXIT_EXPIRED


def cmd_result(settings: Settings, args: argparse.Namespace) -> int:
    req = read_json(settings.requests / f"{args.name}.json")
    if req is None:
        print(f"local_gate: no request named {args.name}", file=sys.stderr)
        return EXIT_REFUSED
    status = effective_status(settings, req)
    if getattr(args, "json", False):
        print(json.dumps(req, indent=1, sort_keys=True))
    else:
        print(f"{args.name}: {status}, sha {req['sha']}, mode {req['mode']}, exit {req.get('exit_code')}")
        summary = settings.out_root / args.name / "summary.tsv"
        if status == "done" and summary.is_file():
            print(summary.read_text(encoding="utf-8"), end="")
    if status != "done":
        return EXIT_BROKEN
    return int(req.get("exit_code", EXIT_BROKEN))


def read_result(settings: Settings, name: str) -> tuple[dict | None, list[str]]:
    """A finished result's state (v2) or a reconstruction from its files (v1), and what disqualifies it."""
    out = settings.out_root / name
    problems = []
    state = read_json(out / "state.json")
    if state is None and (out / "state.json").exists():
        return None, [f"{name}: state.json is unreadable (a version 2 result that cannot be checked)"]
    if state is None and (read_json(settings.requests / f"{name}.json") or {}).get("gate_version") == 2:
        return None, [f"{name}: a version 2 run without its state.json (interrupted, or removed)"]
    summary = out / "summary.tsv"
    sha_file = out / "sha.txt"
    if not summary.is_file() or not sha_file.is_file() or not (out / "nonpass.txt").is_file():
        return None, [f"{name}: no complete result (summary.tsv, sha.txt and nonpass.txt are required)"]
    rows = {}
    for line in summary.read_text(encoding="utf-8").splitlines():
        parts = line.split("\t")
        if len(parts) >= 2:
            rows[parts[0]] = parts[1]
    sha = sha_file.read_text(encoding="utf-8").strip()
    if state is not None:
        if state.get("status") != "done" or state.get("sha") != sha:
            problems.append(f"{name}: state {state.get('status')}, not a finished run of {sha}")
        mode = state.get("mode")
    else:
        mode = "full" if "e2eauth" in rows else "quick"
    missing = [label for label in (STEPS_FULL if mode == "full" else STEPS_QUICK) if label not in rows]
    if missing:
        problems.append(f"{name}: steps without a result: {', '.join(missing)}")
    return {"sha": sha, "mode": mode, "rows": rows, "state": state}, problems


def cmd_check_pr(settings: Settings, args: argparse.Namespace) -> int:
    """Exit 0 only when the branch's full GATE on --sha has no failure the base's full GATE lacks."""
    base, p1 = read_result(settings, args.base)
    branch, p2 = read_result(settings, args.branch)
    problems = p1 + p2
    if branch is not None:
        if branch["sha"] != args.sha:
            problems.append(f"{args.branch}: ran {branch['sha']}, not {args.sha} (HEAD changed: run it again)")
        if branch["mode"] != "full":
            problems.append(f"{args.branch}: a {branch['mode']} GATE never authorises a PR")
    if base is not None:
        if base["mode"] != "full":
            problems.append(f"{args.base}: the reference must be a full GATE")
        if args.base_sha and base["sha"] != args.base_sha:
            problems.append(f"{args.base}: ran {base['sha']}, not the base {args.base_sha}")
    if base is not None and branch is not None:
        for label, state in branch["rows"].items():
            if state != "OK" and base["rows"].get(label, "OK") == "OK":
                problems.append(f"{label}: {state} on the branch, OK on the reference")
        old = set((settings.out_root / args.base / "nonpass.txt").read_text(encoding="utf-8").splitlines())
        new = (settings.out_root / args.branch / "nonpass.txt").read_text(encoding="utf-8").splitlines()
        fresh = [line for line in new if line not in old]
        if fresh:
            problems.append(f"{len(fresh)} nonpass lines absent from the reference, e.g. {fresh[0][:160]}")
    for p in problems:
        print(f"check-pr: {p}")
    print("check-pr: OK" if not problems else "check-pr: REFUSED")
    return 0 if not problems else EXIT_KO


def cmd_cleanup(settings: Settings, _args: argparse.Namespace) -> int:
    """Remove the clones and databases of runs whose process is gone; touch nothing alive.

    A run needs it when it got a clone (`work`) and its own end did not remove everything
    (no `cleaned_at`): it crashed, or was interrupted, broke or ended while PostgreSQL could not
    drop its databases.  Each is cleaned while its liveness lock is held, so a new run of the same
    name is refused meanwhile instead of losing its clone or databases; it is read again under the
    lock, and marked `cleaned_at` only when everything went (else the next cleanup tries again).
    """
    removed, failed = 0, 0
    for listed in all_requests(settings):
        if listed.get("cleaned_at") or not listed.get("work"):
            continue
        liveness = try_lock(settings.state / "alive" / f"{listed['name']}.lock")
        if liveness is None:
            continue                                   # alive: its own end cleans it
        try:
            req = read_json(settings.requests / f"{listed['name']}.json") or {}
            if req.get("cleaned_at") or not req.get("work"):
                continue
            if clean_dead_run(settings, req):
                removed += 1
            else:
                failed += 1
        finally:
            liveness.close()
    print(f"cleanup: {removed} interrupted runs cleaned"
          + (f", {failed} not completely (PostgreSQL? run cleanup again)" if failed else ""))
    return 0 if not failed else EXIT_KO


def clean_dead_run(settings: Settings, req: dict) -> bool:
    """Remove one dead run's clone and databases (the caller holds its liveness lock); True when all went."""
    ok = True
    work = req.get("work")
    if work and Path(work).is_relative_to(settings.state / "work") and Path(work) != settings.state / "work":
        stop_pids(own_leftovers(Path(work)))
        if Path(work).is_dir():
            shutil.rmtree(work, ignore_errors=True)
        ok &= not Path(work).exists()
    db = "gate2_" + req["name"].replace("-", "_")
    for i in range(settings.pytest_budget):
        ok &= pg_exec(settings, f"DROP DATABASE IF EXISTS {db}_w{i} WITH (FORCE)") == 0
    ok &= pg_exec(settings, f"DROP DATABASE IF EXISTS {db} WITH (FORCE)") == 0
    if req.get("status") in ("queued", "running", "attached"):
        req.update(status="crashed", finished_at=req.get("finished_at") or now())
    if ok:
        req["cleaned_at"] = now()
    save_request(settings, req)
    return ok


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Local GATE, version 2")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("name")
    r.add_argument("sha")
    r.add_argument("mode", nargs="?", default="full")
    r.add_argument("--lineage")
    r.add_argument("--force", action="store_true")
    s = sub.add_parser("status")
    s.add_argument("--json", action="store_true")
    w = sub.add_parser("wait")
    w.add_argument("name")
    w.add_argument("--timeout", type=float, default=6 * 3600)
    w.add_argument("--json", action="store_true")
    g = sub.add_parser("result")
    g.add_argument("name")
    g.add_argument("--json", action="store_true")
    c = sub.add_parser("check-pr")
    c.add_argument("--base", required=True)
    c.add_argument("--branch", required=True)
    c.add_argument("--sha", required=True)
    c.add_argument("--base-sha", required=True)
    sub.add_parser("cleanup")
    args = ap.parse_args(argv)
    settings = Settings.from_env()
    return {"run": cmd_run, "status": cmd_status, "wait": cmd_wait, "result": cmd_result,
            "check-pr": cmd_check_pr, "cleanup": cmd_cleanup}[args.cmd](settings, args)


if __name__ == "__main__":
    sys.exit(main())
