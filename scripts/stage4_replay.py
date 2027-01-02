"""Record and replay the calls to build_stix_bundle (issue #1155, lot 0).

    python scripts/stage4_replay.py capture --out DIR pytest TESTS... [-q ...]
    python scripts/stage4_replay.py capture --out DIR script FILE [ARGS...]
    python scripts/stage4_replay.py replay --inputs DIR --out DIR [--hashseed N]
    python scripts/stage4_replay.py diff A B

capture: runs pytest or a script and writes one pickle per call to build_stix_bundle,
made before the function can change its arguments.  The pickles are local and
trusted: keep them out of the repository and never commit them.  An argument that
cannot be pickled is kept as a marker, and the case is skipped at replay.  A callable
(an LLM inferer) is replaced by a recorder that keeps each answer.

replay: runs every case with the code of the current directory.  The clock and uuid4
are frozen, and the process runs under a fixed PYTHONHASHSEED (re-executed if needed).
Each case gives one JSON file: the bundle, the mapping ledger, the arguments as they
are after the call, and the error if there is one.  Lists keep their order; a set has
none of its own, so it is written sorted.  Timings go to timings.json, which diff ignores.

diff: exit 0 when every case file is identical, 1 with the first difference of each
case that differs, 2 when a directory is empty or the case lists differ.
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import enum
import functools
import itertools
import json
import os
import pickle
import re
import runpy
import subprocess
import sys
import time
import uuid
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

#: Keyword arguments that are callables (LLM inferers): their answers are recorded, not pickled.
CALLABLE_ARGS = ("long_distance_infer", "object_property_infer")
FIXED_NOW = dt.datetime(2027, 1, 1, 12, 0, 0, tzinfo=dt.timezone.utc)
#: Modules whose `datetime` name is replaced by the frozen class at replay.
FROZEN_ROOTS = ("pipeline", "api", "models", "stix2")
_UUID_COUNT = {"n": 0}


# ── capture ──────────────────────────────────────────────────────────────────

def _pack(value: Any) -> dict:
    """Pickle one value, or keep a marker saying why it cannot be pickled."""
    try:
        return {"pickle": pickle.dumps(value)}
    except Exception as exc:  # any failure: keep a marker, not the value
        return {"unpicklable": f"{type(value).__qualname__}: {exc}"[:300]}


class _Recorder:
    """Forwards a callable and keeps the repr of its arguments with each answer."""

    def __init__(self, fn: Callable[..., Any]) -> None:
        self.fn = fn
        self.answers: list[tuple[str, dict]] = []

    def __call__(self, *args: Any) -> Any:
        result = self.fn(*args)
        self.answers.append((repr(args), _pack(result)))
        return result


def _recording(original: Callable[..., Any], out: Path) -> Callable[..., Any]:
    """A build_stix_bundle that writes one pickle per call, then calls the original."""
    counter = itertools.count(len(list(out.glob("*.pkl"))) + 1)

    @functools.wraps(original)
    def build_stix_bundle(*args: Any, **kwargs: Any) -> Any:
        index = next(counter)
        case: dict[str, Any] = {
            "nodeid": os.environ.get("PYTEST_CURRENT_TEST", "script"),
            "args": [_pack(a) for a in args],
            "kwargs": {k: _pack(v) for k, v in kwargs.items() if not (k in CALLABLE_ARGS and v is not None)},
        }
        recorders = {k: _Recorder(kwargs[k]) for k in CALLABLE_ARGS if kwargs.get(k) is not None}
        kwargs.update(recorders)
        error = None
        try:
            return original(*args, **kwargs)
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"[:300]
            raise
        finally:
            case["error"] = error
            case["answers"] = {k: r.answers for k, r in recorders.items()}
            slug = re.sub(r"[^A-Za-z0-9_.-]+", "_", case["nodeid"])[:80]
            with (out / f"{index:05d}_{slug}.pkl").open("wb") as f:
                pickle.dump(case, f)

    return build_stix_bundle


def install_capture(out: Path) -> None:
    """Make every reference to build_stix_bundle, already imported or not, record its calls."""
    out.mkdir(parents=True, exist_ok=True)
    import pipeline.stage4_stix_mapping as stage4

    original = stage4.build_stix_bundle
    recorder = _recording(original, out)
    for module in list(sys.modules.values()):
        namespace = getattr(module, "__dict__", {})
        for name, value in list(namespace.items()):
            if value is original:
                namespace[name] = recorder


def _capture(args: argparse.Namespace) -> int:
    sys.path.insert(0, os.getcwd())
    install_capture(Path(args.out))
    if args.what == "pytest":
        import pytest

        return int(pytest.main(args.rest))
    script, *rest = args.rest
    sys.argv = [script, *rest]
    runpy.run_path(script, run_name="__main__")
    return 0


# ── replay ───────────────────────────────────────────────────────────────────

class _FrozenMeta(type):
    """isinstance() and issubclass() still see the real datetime, not the subclass below."""

    def __instancecheck__(cls, obj: Any) -> bool:
        return isinstance(obj, dt.datetime)

    def __subclasscheck__(cls, sub: type) -> bool:
        return issubclass(sub, dt.datetime)


class _FrozenDatetime(dt.datetime, metaclass=_FrozenMeta):
    """datetime whose now() and utcnow() return FIXED_NOW."""

    @classmethod
    def now(cls, tz: Any = None) -> dt.datetime:  # type: ignore[override]  # a plain datetime, as the real now()
        return FIXED_NOW if tz else FIXED_NOW.replace(tzinfo=None)

    @classmethod
    def utcnow(cls) -> dt.datetime:  # type: ignore[override]
        return FIXED_NOW.replace(tzinfo=None)


def _fake_uuid4() -> uuid.UUID:
    """uuid4 numbered from 1 in each case, so the same code gives the same ids."""
    _UUID_COUNT["n"] += 1
    return uuid.UUID(int=_UUID_COUNT["n"], version=4)


def _freeze_uuid() -> None:
    # Before any import of the code under test: `from uuid import uuid4` binds at import time.
    uuid.uuid4 = _fake_uuid4


def _freeze_clock() -> None:
    """stix2 stamps created/modified with STIXdatetime.now(); the code under test uses datetime.now()."""
    import stix2.utils

    stix2.utils.STIXdatetime.now = classmethod(
        lambda cls, tz=None: cls(FIXED_NOW if tz else FIXED_NOW.replace(tzinfo=None)))
    for module in list(sys.modules.values()):
        name = getattr(module, "__name__", "") or ""
        if name.split(".")[0] not in FROZEN_ROOTS:
            continue
        namespace = getattr(module, "__dict__", {})
        for key, value in list(namespace.items()):
            if value is dt.datetime:
                namespace[key] = _FrozenDatetime


def _unpack(packed: dict) -> Any:
    return pickle.loads(packed["pickle"])


def _answerer(key: str, table: dict[str, list]) -> Callable[..., Any]:
    """The recorded answer for the same arguments, in call order: no LLM is called."""
    def answer(*call_args: Any) -> Any:
        found = table.get(repr(call_args))
        if not found:
            raise LookupError(f"{key}: no recorded answer for {repr(call_args)[:200]}")
        return found.pop(0)

    return answer


def _canon(value: Any) -> Any:
    """A JSON-ready form that keeps the order of every list and object."""
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, bytes):
        return {"bytes": base64.b64encode(value).decode("ascii")}
    if isinstance(value, enum.Enum):
        return _canon(value.value)
    if isinstance(value, (dt.date, dt.datetime)):
        return value.isoformat()
    if callable(value):
        return {"callable": getattr(value, "__qualname__", type(value).__qualname__)}
    if isinstance(value, Mapping):
        return {str(k): _canon(v) for k, v in value.items()}
    if isinstance(value, (set, frozenset)):
        # A set has no order: sort its items, or the hash seed would show in the output.
        return sorted((_canon(v) for v in value), key=lambda v: json.dumps(v, sort_keys=True))
    if isinstance(value, (list, tuple)):
        return [_canon(v) for v in value]
    if hasattr(value, "__dict__"):
        return {"type": type(value).__qualname__, "vars": _canon(vars(value))}
    return {"type": type(value).__qualname__, "repr": repr(value)}


def _dump(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, indent=1) + "\n"


def _run_case(path: Path) -> tuple[dict, dict]:
    """Replay one pickle: (the case JSON, its timing)."""
    from pipeline.bundle_ledger import MappingLedger
    from pipeline.stage4_stix_mapping import build_stix_bundle

    with path.open("rb") as f:
        case = pickle.load(f)
    packed = [*case["args"], *case["kwargs"].values()]
    answers = [p for rows in case["answers"].values() for _, p in rows]
    if any("unpicklable" in p for p in [*packed, *answers]):
        return {"case": path.stem, "skipped": "an argument or an answer cannot be pickled"}, {}
    args = [_unpack(p) for p in case["args"]]
    kwargs = {k: _unpack(p) for k, p in case["kwargs"].items()}
    for key, rows in case["answers"].items():
        table: dict[str, list] = {}
        for args_repr, packed_answer in rows:
            table.setdefault(args_repr, []).append(_unpack(packed_answer))
        kwargs[key] = _answerer(key, table)
    _UUID_COUNT["n"] = 0
    started = time.perf_counter()
    error = None
    bundle = None
    try:
        bundle = build_stix_bundle(*args, **kwargs)
    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"[:300]
    seconds = time.perf_counter() - started
    ledger = kwargs.get("ledger")
    after = {f"#{i}": v for i, v in enumerate(args)} | kwargs
    out = {
        "case": path.stem,
        "error": error,
        "bundle": json.loads(bundle.serialize()) if bundle is not None else None,
        "ledger": ledger.to_dict() if isinstance(ledger, MappingLedger) else None,
        "args_after": {k: _canon(v) for k, v in after.items()
                       if not isinstance(v, MappingLedger) and not callable(v)},
    }
    return out, {"seconds": round(seconds, 4), "input_bytes": path.stat().st_size}


def _replay(args: argparse.Namespace, argv: list[str]) -> int:
    if os.environ.get("PYTHONHASHSEED") != str(args.hashseed):
        env = {**os.environ, "PYTHONHASHSEED": str(args.hashseed)}
        return subprocess.call([sys.executable, str(Path(__file__).resolve()), *argv], env=env)
    sys.path.insert(0, os.getcwd())
    _freeze_uuid()
    _freeze_clock()
    import pipeline.stage4_stix_mapping  # the code under test, from the current directory

    _freeze_clock()  # the modules imported just now also take the frozen datetime
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    timings: dict[str, Any] = {
        "hashseed": args.hashseed,
        "code": str(Path(pipeline.stage4_stix_mapping.__file__).resolve()),
        "cases": {},
    }
    for path in sorted(Path(args.inputs).glob("*.pkl")):
        case, timing = _run_case(path)
        (out_dir / f"{path.stem}.json").write_text(_dump(case), encoding="utf-8")
        if timing:
            timings["cases"][path.stem] = timing
    (out_dir / "timings.json").write_text(_dump(timings), encoding="utf-8")
    return 0


# ── diff ─────────────────────────────────────────────────────────────────────

def _first_difference(a: Any, b: Any, path: str = "$") -> str | None:
    """The JSON path and the two values at the first difference, or None."""
    if type(a) is not type(b):
        return f"{path}: {json.dumps(a)[:120]} != {json.dumps(b)[:120]}"
    if isinstance(a, dict):
        if list(a) != list(b):
            return f"{path}: keys {list(a)[:8]} != {list(b)[:8]}"
        for key in a:
            found = _first_difference(a[key], b[key], f"{path}.{key}")
            if found:
                return found
        return None
    if isinstance(a, list):
        if len(a) != len(b):
            return f"{path}: length {len(a)} != {len(b)}"
        for i, (x, y) in enumerate(zip(a, b, strict=True)):
            found = _first_difference(x, y, f"{path}[{i}]")
            if found:
                return found
        return None
    return None if a == b else f"{path}: {json.dumps(a)[:120]} != {json.dumps(b)[:120]}"


def _cases(directory: Path) -> list[str]:
    return sorted(p.name for p in directory.glob("*.json") if p.name != "timings.json")


def _diff(args: argparse.Namespace) -> int:
    a, b = Path(args.a), Path(args.b)
    names_a, names_b = _cases(a), _cases(b)
    if not names_a or not names_b:
        print(f"error: empty directory: {a if not names_a else b}")
        return 2
    if names_a != names_b:
        print(f"error: the case lists differ: only in A {sorted(set(names_a) - set(names_b))[:5]}, "
              f"only in B {sorted(set(names_b) - set(names_a))[:5]}")
        return 2
    differing = 0
    for name in names_a:
        if (a / name).read_bytes() == (b / name).read_bytes():
            continue
        differing += 1
        found = _first_difference(json.loads((a / name).read_text(encoding="utf-8")),
                                  json.loads((b / name).read_text(encoding="utf-8")))
        print(f"DIFF {name}: {found or 'the bytes differ, the JSON is equal (formatting)'}")
    if differing:
        print(f"{differing} of {len(names_a)} cases differ")
        return 1
    print(f"identical: {len(names_a)} cases")
    return 0


# ── entry point ──────────────────────────────────────────────────────────────

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    cap = sub.add_parser("capture", help="record the calls of pytest or of a script")
    cap.add_argument("--out", required=True)
    cap.add_argument("what", choices=["pytest", "script"])
    cap.add_argument("rest", nargs=argparse.REMAINDER)
    rep = sub.add_parser("replay", help="replay the recorded calls with the current code")
    rep.add_argument("--inputs", required=True)
    rep.add_argument("--out", required=True)
    rep.add_argument("--hashseed", type=int, default=0)
    dif = sub.add_parser("diff", help="compare two replay directories")
    dif.add_argument("a")
    dif.add_argument("b")
    args = parser.parse_args(argv)
    if args.command == "capture":
        return _capture(args)
    if args.command == "replay":
        return _replay(args, sys.argv[1:] if argv is None else argv)
    return _diff(args)


if __name__ == "__main__":
    sys.exit(main())
