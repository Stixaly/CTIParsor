"""Split the pytest suite into shards, then prove every collected test ran once.

One implementation for CI (the pytest matrix of ci.yml) and the local GATE
(scripts/gate/local_gate.py).  Standard library only: the plan job runs it
before any dependency is installed.

    plan    --shards N [--timings FILE] --out plan.json
            The test files `pytest` would collect (pytest.ini: testpaths,
            python_files, norecursedirs), each given whole to one shard, from
            the longest to the shortest, to the least loaded shard.  A file's
            cost is its time in FILE ("seconds<TAB>path" lines); a file with no
            time costs its size times the seconds per byte of the timed files,
            and with no usable FILE at all, its size.  The plan depends only on
            the commit and FILE: the same inputs give the same plan, and its
            sha256 names it.
    files   --plan plan.json --shard I
            The files of shard I, one per line (pytest's arguments).
    verify  --plan plan.json --reports DIR [--inventory FILE]
            Reads each shard's report (scripts/ci/pytest_shard_report.py) and
            fails unless every shard of the plan reported once, on this plan,
            to the end; no test was collected by two shards or outside its
            shard's files; every collected test ran; and, with --inventory (a
            collect-only report of the whole suite), the shards together
            collected exactly the inventory.  Prints one pytest summary line
            for the whole run ("==== N passed, ... in Xs (S shards) ====").
            Exit 0: all ran and passed; 1: a test failed or errored; 2: the
            run is incomplete or inconsistent (never a pass).
    timings --plan plan.json --junit FILE... --out timings.tsv
            Seconds per test file, from the shards' JUnit reports.
    merge-timings --history FILE --new timings.tsv [--weight 0.5]
            Folds a run's timings into the history, under a lock, written
            atomically.  Files the run did not time keep their old value.
"""
from __future__ import annotations

import argparse
import configparser
import fnmatch
import hashlib
import json
import os
import sys
import tempfile
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

PLAN_VERSION = 1
# pytest's default norecursedirs (used when pytest.ini names none).
DEFAULT_NORECURSE = ["*.egg", ".*", "_darcs", "build", "CVS", "dist", "node_modules", "venv", "{arch}"]
# Order of pytest's own summary line.
SUMMARY_ORDER = ["failed", "passed", "skipped", "deselected", "xfailed", "xpassed", "warnings", "error"]


class PlanError(Exception):
    """The plan, a report or the inventory cannot be trusted."""


# ── Discovery ────────────────────────────────────────────────────────────────

def _ini(root: Path) -> configparser.SectionProxy:
    ini = configparser.ConfigParser(interpolation=None)
    ini.read(root / "pytest.ini", encoding="utf-8")
    if not ini.has_section("pytest"):
        raise PlanError(f"{root / 'pytest.ini'} has no [pytest] section")
    return ini["pytest"]


def test_files(root: Path) -> list[str]:
    """The files `pytest` with no argument collects from `root`, as posix paths relative to it."""
    section = _ini(root)
    patterns = section.get("python_files", "test_*.py *_test.py").split()
    roots = section.get("testpaths", ".").split()
    norecurse = section.get("norecursedirs", " ".join(DEFAULT_NORECURSE)).split()
    found: set[str] = set()
    for top in roots:
        base = root / top
        if not base.is_dir():
            raise PlanError(f"testpaths names {top!r}, which is not a directory")
        for dirpath, dirnames, filenames in os.walk(base):
            here = Path(dirpath)
            dirnames[:] = sorted(
                d for d in dirnames
                if not any(fnmatch.fnmatch(d, p) for p in norecurse)
                and d != "__pycache__"
                and not (here / d / "pyvenv.cfg").exists())
            for name in filenames:
                if name.endswith(".py") and any(fnmatch.fnmatch(name, p) for p in patterns):
                    found.add((here / name).relative_to(root).as_posix())
    return sorted(found)


# ── Plan ─────────────────────────────────────────────────────────────────────

def read_timings(path: Path | None) -> dict[str, float]:
    """`seconds<TAB>path` lines; a missing file or a malformed line is ignored, never fatal."""
    known: dict[str, float] = {}
    if path is None or not path.is_file():
        return known
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return known
    for line in text.splitlines():
        seconds, sep, name = line.partition("\t")
        try:
            value = float(seconds)
        except ValueError:
            continue
        if sep and name.strip() and 0 <= value < float("inf"):
            known[name.strip()] = value
    return known


MIN_COST = 0.05  # seconds: what collecting and importing a file costs at least


def costs(root: Path, files: list[str], known: dict[str, float]) -> dict[str, float]:
    size = {f: max((root / f).stat().st_size, 1) for f in files}
    timed = [f for f in files if f in known]
    if not timed or sum(known[f] for f in timed) <= 0:
        return {f: float(size[f]) for f in files}
    per_byte = sum(known[f] for f in timed) / sum(size[f] for f in timed)
    return {f: max(MIN_COST, known[f] if f in known else size[f] * per_byte) for f in files}


def plan_sha(groups: list[list[str]]) -> str:
    canon = json.dumps({"version": PLAN_VERSION, "groups": groups}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def make_plan(root: Path, shards: int, timings: Path | None) -> dict:
    if not 1 <= shards <= 64:
        raise PlanError("shards: 1 to 64")
    files = test_files(root)
    if not files:
        raise PlanError("no test file found")
    known = read_timings(timings)
    cost = costs(root, files, known)
    groups: list[list[str]] = [[] for _ in range(shards)]
    load = [0.0] * shards
    for f in sorted(files, key=lambda f: (-cost[f], f)):
        i = min(range(shards), key=lambda k: (load[k], len(groups[k]), k))
        groups[i].append(f)
        load[i] += cost[f]
    groups = [sorted(g) for g in groups]
    if any(not g for g in groups):
        raise PlanError(f"{shards} shards for {len(files)} files: a shard would be empty")
    return {
        "version": PLAN_VERSION,
        "shards": shards,
        "groups": groups,
        "sha256": plan_sha(groups),
        "files": len(files),
        "timed_files": sum(f in known for f in files),
        "expected_cost": [round(x, 1) for x in load],
        "timings_sha256": hashlib.sha256(timings.read_bytes()).hexdigest()
        if timings is not None and timings.is_file() else None,
    }


def load_plan(path: Path) -> dict:
    try:
        plan = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise PlanError(f"plan {path}: unreadable ({exc})") from exc
    groups = plan.get("groups") if isinstance(plan, dict) else None
    if (not isinstance(groups, list) or not groups
            or not all(isinstance(g, list) and g and all(isinstance(f, str) for f in g) for g in groups)):
        raise PlanError(f"plan {path}: no valid groups")
    if plan.get("version") != PLAN_VERSION or plan.get("sha256") != plan_sha(groups) \
            or plan.get("shards") != len(groups):
        raise PlanError(f"plan {path}: version, shard count or sha256 does not match its groups")
    every = [f for g in groups for f in g]
    if len(every) != len(set(every)):
        raise PlanError(f"plan {path}: a file is in two shards")
    return plan


# ── Verification ─────────────────────────────────────────────────────────────

def _load_report(path: Path) -> dict:
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise PlanError(f"{path.name}: unreadable ({exc})") from exc
    if not isinstance(report, dict):
        raise PlanError(f"{path.name}: not a report")
    return report


def _nodeid_file(nodeid: str) -> str:
    return nodeid.split("::", 1)[0]


def summary_line(stats: Counter, seconds: float, shards: int) -> str:
    parts = [f"{stats[k]} {k if k != 'error' else ('errors' if stats[k] != 1 else 'error')}"
             for k in SUMMARY_ORDER if stats.get(k)]
    if not parts:
        parts = ["no tests ran"]
    return f"==== {', '.join(parts)} in {seconds:.2f}s ({shards} shards) ===="


def verify(plan: dict, reports_dir: Path, inventory: Path | None) -> tuple[int, list[str], str]:
    """(exit code, problems, summary line).  Problems make the code 2 whatever the tests did."""
    groups: list[list[str]] = plan["groups"]
    problems: list[str] = []
    by_index: dict[int, dict] = {}
    for path in sorted(reports_dir.glob("shard-*.json")):
        try:
            report = _load_report(path)
        except PlanError as exc:
            problems.append(str(exc))
            continue
        index = report.get("shard")
        if isinstance(index, bool) or not isinstance(index, int) or not 0 <= index < len(groups):
            problems.append(f"{path.name}: shard index {index!r} is not in the plan")
            continue
        if index in by_index:
            problems.append(f"shard {index} reported twice")
            continue
        by_index[index] = report

    stats: Counter = Counter()
    seconds = 0.0
    owner: dict[str, int] = {}
    failed_shards: list[int] = []
    for index in range(len(groups)):
        got = by_index.get(index)
        if got is None:
            problems.append(f"shard {index}: no report (the shard did not run, or died before the end)")
            continue
        report = got
        if report.get("plan_sha256") != plan["sha256"]:
            problems.append(f"shard {index}: ran another plan ({report.get('plan_sha256')!r})")
        if report.get("finished") is not True or report.get("collect_only") is not False:
            problems.append(f"shard {index}: the session did not run to its end")
        collected = report.get("collected")
        ran = report.get("ran")
        if not isinstance(collected, list) or not isinstance(ran, list):
            problems.append(f"shard {index}: no list of collected and run tests")
            continue
        files = set(groups[index])
        outside = sorted({_nodeid_file(n) for n in collected} - files)
        if outside:
            problems.append(f"shard {index}: collected tests outside its files: {', '.join(outside[:5])}")
        if len(collected) != len(set(collected)):
            problems.append(f"shard {index}: a test was collected twice")
        for nodeid in collected:
            if nodeid in owner and owner[nodeid] != index:
                problems.append(f"{nodeid}: collected by shards {owner[nodeid]} and {index}")
            owner[nodeid] = index
        missing = set(collected) - set(ran)
        if missing:
            problems.append(f"shard {index}: {len(missing)} collected tests never ran, e.g. {sorted(missing)[0]}")
        for key, value in (report.get("stats") or {}).items():
            if isinstance(value, int) and key in SUMMARY_ORDER:
                stats[key] += value
        if isinstance(report.get("duration"), (int, float)):
            seconds = max(seconds, float(report["duration"]))
        if report.get("exitstatus") != 0:
            failed_shards.append(index)

    if inventory is not None:
        try:
            inv = _load_report(inventory)
        except PlanError as exc:
            problems.append(f"inventory: {exc}")
        else:
            if inv.get("collect_only") is not True or inv.get("finished") is not True \
                    or inv.get("exitstatus") != 0 or not isinstance(inv.get("collected"), list):
                problems.append("inventory: not a complete collect-only report of the suite")
            else:
                expected = inv["collected"]
                if len(expected) != len(set(expected)):
                    problems.append("inventory: a test id appears twice")
                lost = set(expected) - set(owner)
                extra = set(owner) - set(expected)
                if lost:
                    problems.append(f"{len(lost)} tests of the inventory ran in no shard, e.g. {sorted(lost)[0]}")
                if extra:
                    problems.append(f"{len(extra)} tests ran that the inventory does not list, "
                                    f"e.g. {sorted(extra)[0]}")
    line = summary_line(stats, seconds, len(groups))
    if problems:
        return 2, problems, line
    if failed_shards or stats.get("failed") or stats.get("error"):
        return 1, [f"shard {i}: pytest exited non-zero" for i in failed_shards], line
    return 0, [], line


# ── Timings ──────────────────────────────────────────────────────────────────

def junit_timings(plan: dict, junits: list[Path]) -> dict[str, float]:
    names = {f[:-3].replace("/", "."): f for g in plan["groups"] for f in g}
    spent: dict[str, float] = {}
    for junit in junits:
        for case in ET.parse(junit).iter("testcase"):
            parts = (case.get("classname") or "").split(".")
            for size in range(len(parts), 0, -1):
                f = names.get(".".join(parts[:size]))
                if f:
                    try:
                        spent[f] = spent.get(f, 0.0) + float(case.get("time") or 0)
                    except ValueError:
                        pass
                    break
    return spent


def write_timings(path: Path, timings: dict[str, float]) -> None:
    _atomic_write(path, "".join(f"{s:.1f}\t{f}\n" for f, s in sorted(timings.items())))


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def merge_timings(history: Path, new: dict[str, float], weight: float) -> dict[str, float]:
    """history := (1 - weight) * old + weight * new, file by file, under an exclusive lock."""
    import fcntl

    if not 0 < weight <= 1:
        raise PlanError("weight: in (0, 1]")
    history.parent.mkdir(parents=True, exist_ok=True)
    with open(f"{history}.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        old = read_timings(history)
        merged = dict(old)
        for f, s in new.items():
            merged[f] = s if f not in old else (1 - weight) * old[f] + weight * s
        write_timings(history, merged)
    return merged


# ── CLI ──────────────────────────────────────────────────────────────────────

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Split the pytest suite into shards and verify the run.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("plan")
    p.add_argument("--shards", type=int, required=True)
    p.add_argument("--timings", type=Path)
    p.add_argument("--root", type=Path, default=Path("."))
    p.add_argument("--out", type=Path, required=True)
    f = sub.add_parser("files")
    f.add_argument("--plan", type=Path, required=True)
    f.add_argument("--shard", type=int, required=True)
    v = sub.add_parser("verify")
    v.add_argument("--plan", type=Path, required=True)
    v.add_argument("--reports", type=Path, required=True)
    v.add_argument("--inventory", type=Path)
    t = sub.add_parser("timings")
    t.add_argument("--plan", type=Path, required=True)
    t.add_argument("--junit", type=Path, nargs="+", required=True)
    t.add_argument("--out", type=Path, required=True)
    m = sub.add_parser("merge-timings")
    m.add_argument("--history", type=Path, required=True)
    m.add_argument("--new", type=Path, required=True)
    m.add_argument("--weight", type=float, default=0.5)
    args = ap.parse_args(argv)
    try:
        if args.cmd == "plan":
            plan = make_plan(args.root, args.shards, args.timings)
            _atomic_write(args.out, json.dumps(plan, indent=1, sort_keys=True) + "\n")
            print(f"plan {plan['sha256'][:12]}: {plan['files']} files ({plan['timed_files']} timed) "
                  f"in {plan['shards']} shards, expected cost {plan['expected_cost']}")
            return 0
        if args.cmd == "files":
            plan = load_plan(args.plan)
            if not 0 <= args.shard < len(plan["groups"]):
                raise PlanError(f"shard {args.shard} is not in the plan")
            print("\n".join(plan["groups"][args.shard]))
            return 0
        if args.cmd == "verify":
            plan = load_plan(args.plan)
            code, problems, line = verify(plan, args.reports, args.inventory)
            for problem in problems:
                print(f"shard_plan: {problem}", file=sys.stderr)
            print(line)
            return code
        if args.cmd == "timings":
            plan = load_plan(args.plan)
            write_timings(args.out, junit_timings(plan, args.junit))
            return 0
        if args.cmd == "merge-timings":
            merged = merge_timings(args.history, read_timings(args.new), args.weight)
            print(f"history: {len(merged)} files")
            return 0
    except PlanError as exc:
        print(f"shard_plan: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    sys.exit(main())
