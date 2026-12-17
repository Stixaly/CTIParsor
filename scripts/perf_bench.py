#!/usr/bin/env python3
"""Local performance measurements for the CTIParsor pipeline (#686)."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
import random
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASELINE = ROOT / "docs/eval/perf-baseline.json"
PIPELINE_CLI = ROOT / "main.py"
SCHEMA = 1
REPEAT = 5
METRICS = ("wall", "cpu")


def _paragraphs(n):
    rng = random.Random(686)
    return [f"Observation {i}: station {rng.randrange(10**7):07d} recorded a transfer."
            for i in range(n)]


def _html(n):
    from pipeline.stage1_ingestion import html_to_text

    paragraphs = _paragraphs(n)
    page = "<html><body>" + "".join(f"<p>{line}</p>" for line in paragraphs) + "</body></html>"
    return lambda: lambda: html_to_text(page), lambda result: result.split() == " ".join(paragraphs).split()


def _chunks(n):
    from pipeline.stage1_ingestion import chunk_text

    text = "\n\n".join(_paragraphs(n))
    return (lambda: lambda: chunk_text(text, overlap=0),
            lambda chunks: len(chunks) > 1 and "\n\n".join(chunks) == text)


def _ips(n):
    # Benchmarking-only address range (RFC 2544), never destinations of a request.
    return [f"198.18.{i // 254}.{1 + i % 254}" for i in range(n)]


def _extraction(n):
    from models.schemas import EntityType
    from pipeline.stage2_extraction import extract_entities

    expected = set(_ips(n))
    text = "\n".join(f"An outbound connection was recorded to {ip}." for ip in _ips(n))
    return (lambda: lambda: extract_entities(text, host_artifacts=False),
            lambda entities: {e.value for e in entities if e.entity_type == EntityType.IPV4} == expected)


def _gazetteer(n):
    from pipeline.stage2b_gazetteer import match_gazetteer

    text = "\n".join(_paragraphs(n)) + "\nThe intrusion was attributed to APT29."
    return (lambda: lambda: match_gazetteer(text),
            lambda entities: any(e.value == "APT29" and e.mentions for e in entities))


def _mapping(n):
    from models.schemas import EntityType, RawEntity
    from pipeline.stage3_llm import LLMEnrichmentResult
    from pipeline.stage4_stix_mapping import build_stix_bundle

    ips = _ips(n)
    enrichment = LLMEnrichmentResult()

    def prepare():
        entities = [RawEntity(value=ip, entity_type=EntityType.IPV4, confidence=1.0) for ip in ips]
        return lambda: build_stix_bundle(
            entities, enrichment, "Synthetic observations", graph_completion=False,
        )

    return prepare, lambda bundle: sum(o.type == "ipv4-addr" for o in bundle.objects) == n


def _graph(n):
    import stix2

    from pipeline.stage4b_graph_completion import complete_graph

    rng = random.Random(686)
    timestamp = "2026-01-01T00:00:00Z"

    def fields(kind):
        identifier = uuid.UUID(int=rng.getrandbits(128), version=4)
        return {"id": f"{kind}--{identifier}", "created": timestamp, "modified": timestamp}

    objects = []
    for i in range(n):
        actor = stix2.IntrusionSet(name=f"Synthetic group {i}", **fields("intrusion-set"))
        malware = stix2.Malware(name=f"Synthetic family {i}", is_family=True, **fields("malware"))
        technique = stix2.AttackPattern(name=f"Synthetic technique {i}", **fields("attack-pattern"))
        objects.extend((actor, malware, technique,
                        stix2.Relationship(actor, "uses", malware, **fields("relationship")),
                        stix2.Relationship(malware, "uses", technique, **fields("relationship"))))

    def prepare():
        nodes = list(objects)  # completion appends objects; STIX inputs are immutable
        return lambda: complete_graph(nodes)

    return prepare, lambda stats: stats.transitive_added == n and not stats.notes


def _bundle(n):
    rng = random.Random(686)
    objects = [
        {"type": "ipv4-addr", "spec_version": "2.1",
         "id": f"ipv4-addr--{uuid.uuid5(uuid.NAMESPACE_OID, ip)}", "value": ip}
        for ip in _ips(n)
    ]
    return {"type": "bundle", "id": f"bundle--{uuid.UUID(int=rng.getrandbits(128), version=4)}",
            "objects": objects}


def _validation(n):
    from pipeline.stage5_validation import VALIDATED, install_schemas, validate_bundle

    if not install_schemas():
        raise ValueError("STIX schemas must be installed before timing validation")
    serialized = json.dumps(_bundle(n))
    return (lambda: lambda: validate_bundle(serialized, quiet=True),
            lambda result: result.status == VALIDATED)


def _lint(n):
    from pipeline.bundle_lint import lint_bundle

    bundle = _bundle(n)
    return lambda: lambda: lint_bundle(bundle, None), lambda result: result["counts"]["L06"] == n


_WORKLOADS = {
    "html_to_text": (256, _html),
    "chunk_text": (2048, _chunks),
    "extract_entities": (32, _extraction),
    "match_gazetteer": (32, _gazetteer),
    "build_stix_bundle": (24, _mapping),
    "complete_graph": (16, _graph),
    "validate_bundle": (12, _validation),
    "lint_bundle": (512, _lint),
}
SIZES = {name: (n, 4 * n) for name, (n, _) in _WORKLOADS.items()}
CASES = {name: factory for name, (_, factory) in _WORKLOADS.items()}


def measure(case, wall=time.perf_counter, cpu=time.process_time):
    prepare, verify = case
    action = prepare()
    start_wall, start_cpu = wall(), cpu()
    result = action()
    elapsed_cpu, elapsed_wall = cpu() - start_cpu, wall() - start_wall
    if not verify(result):
        raise ValueError("benchmark did not produce the expected result")
    return {"wall": elapsed_wall, "cpu": elapsed_cpu}


def _samples(cases, repeat):
    samples = {size: [] for size in cases}
    sizes = tuple(cases)
    for i in range(repeat):
        for size in (sizes if i % 2 == 0 else reversed(sizes)):
            try:
                samples[size].append(measure(cases[size]))
            except ValueError as exc:
                raise ValueError(f"size {size}: {exc}") from exc
    return samples


def _cases(name, factory=None):
    build = factory or CASES[name]
    return {size: build(size) for size in SIZES[name]}


def _stats(samples):
    if not isinstance(samples, list) or not samples or any(
        type(sample) not in (int, float) or not math.isfinite(sample) or sample <= 0
        for sample in samples
    ):
        raise ValueError("expected non-empty, positive, finite timing samples")
    median = statistics.median(samples)
    return {"median": median, "mad": statistics.median(abs(x - median) for x in samples),
            "min": min(samples), "max": max(samples), "samples": samples}


def series(samples):
    return {metric: _stats([sample[metric] for sample in samples]) for metric in METRICS}


def _ratio(small, large):
    return statistics.median(b["cpu"] / a["cpu"] for a, b in zip(small, large, strict=True))


def growth(name, factory=None):
    cases = _cases(name, factory)
    _samples(cases, 1)
    return _ratio(*_samples(cases, REPEAT).values())


def check_growth(measure_growth, limit):
    first = measure_growth()
    if first > limit:
        retry = measure_growth()
        if retry > limit:
            raise AssertionError(f"CPU growth {first:.3f}x; retry {retry:.3f}x; limit {limit:.3f}x")


def _env(**overrides):
    env = {key: os.environ[key] for key in ("PATH", "HOME", "XDG_CACHE_HOME", "SYSTEMROOT")
           if key in os.environ}
    env.update(PYTHON_DOTENV_DISABLED="1", PYTHONDONTWRITEBYTECODE="1",
               ENTITY_OVERRIDES_ENABLED="0", SKIP_HEAVY_MODELS="1",
               LOG_LEVEL="ERROR", PYTHONHASHSEED="0")
    env.update(overrides)
    return env


def _worker(function, *args):
    code = (f"import json, sys; from scripts.perf_bench import {function}; "
            f"print(json.dumps({function}(*sys.argv[1:])))")
    output = subprocess.run(
        [sys.executable, "-c", code, *map(str, args)], cwd=ROOT, env=_env(),
        capture_output=True, text=True, timeout=600, check=False,
    )
    if output.returncode:
        # The last line names the error; the traceback above it only holds local paths.
        detail = output.stderr.strip().splitlines()
        raise ValueError(detail[-1] if detail else f"benchmark child exited {output.returncode}")
    return json.loads(output.stdout)


def _run_size(name, size, repeat):
    n = int(size)
    case = CASES[name](n)
    return {"cold": measure(case), **series(_samples({n: case}, int(repeat))[n])}


def _hot(name, repeat):
    cases = _cases(name)
    _samples(cases, 1)
    return _samples(cases, int(repeat))


def _git(*args):
    for exe in ("git", "git.exe"):
        if shutil.which(exe):
            output = subprocess.run(
                [exe, "--no-optional-locks", "-c", f"safe.directory={ROOT}", *args],
                cwd=ROOT, capture_output=True,
                text=True, timeout=15, check=False,
            )
            if output.returncode == 0:
                return output.stdout.strip()
    raise ValueError("Git revision is unavailable; run from a Git checkout")


def _proc_field(path, field):
    with Path(path).open(encoding="utf-8") as source:
        for line in source:
            key, _, value = line.partition(":")
            if key.strip() == field:
                return value.strip()
    raise ValueError(f"cannot identify {field}")


def metadata():
    return {
        "commit": _git("rev-parse", "HEAD"),
        "dirty": bool(_git("status", "--porcelain")),
        "python": platform.python_version(),
        "platform": f"{platform.system()} {platform.release()} {platform.machine()}",
        "cpu": _proc_field("/proc/cpuinfo", "model name"),
        "logical_cores": os.cpu_count(),
        "ram_kib": int(_proc_field("/proc/meminfo", "MemTotal").split()[0]),
        "date": datetime.now(timezone.utc).isoformat(),
    }


def _machine_key():
    # Stable within the machine/OS installation, without serializing its raw ID.
    machine = Path("/etc/machine-id").read_text(encoding="ascii").strip()
    if not re.fullmatch(r"[a-f0-9]{32}", machine) or machine == "0" * 32:
        raise ValueError("Linux machine ID is unavailable; cannot produce comparable measurements")
    return hashlib.sha256(f"ctiparsor-perf:{machine}".encode()).hexdigest()


def _invalid_constant(constant):
    raise ValueError(f"{constant} is not valid JSON")


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"), parse_constant=_invalid_constant)


def write_json(path, data):
    path.write_text(json.dumps(data, indent=2, allow_nan=False) + "\n", encoding="utf-8")


def run(names, repeat):
    host = {**metadata(), "machine": _machine_key()}
    data = {"kind": "microbench", "schema": SCHEMA, "metadata": host, "cases": {}}
    for name in names:
        data["cases"][name] = {str(size): _worker("_run_size", name, size, repeat)
                               for size in SIZES[name]}
    return data


@contextmanager
def cpu_load():
    """Run one competing Python busy loop on the same logical CPU."""
    original = os.sched_getaffinity(0)
    os.sched_setaffinity(0, {min(original)})
    try:
        with subprocess.Popen(
            [sys.executable, "-c", "import time\nend = time.monotonic() + 180\n"
             "while time.monotonic() < end:\n    pass"],
            env=_env(), cwd=ROOT,
        ) as process:
            try:
                yield
                if process.poll() is not None:
                    raise ValueError("artificial CPU load ended before the measurements")
            finally:
                process.terminate()
    finally:
        os.sched_setaffinity(0, original)


def _calibration_round():
    measured = {}
    for name in SIZES:
        hot = _hot(name, REPEAT)
        measured[name] = {
            "ratio": _ratio(*hot.values()),
            "medians": {size: {metric: _stats([s[metric] for s in samples])["median"]
                               for metric in METRICS} for size, samples in hot.items()},
        }
    return measured


def growth_limit(name, ratio_min, ratio_max):
    """Separate linear growth at 4N from quadratic growth at that same size."""
    limit = math.sqrt(max(ratio_max, 4) * 16)
    noisy_peak = ratio_max + 3 * (ratio_max - ratio_min)
    if noisy_peak >= limit:
        raise ValueError(
            f"{name}: calibration is too noisy: the peak {ratio_max:.3f}x plus three "
            f"observed ranges reaches {noisy_peak:.3f}x (growth limit {limit:.3f}x)"
        )
    return limit


def calibrate(rounds):
    host = metadata()
    calm = [_worker("_calibration_round") for _ in range(rounds)]
    loaded = []
    for _ in range(rounds):
        with cpu_load():
            loaded.append(_worker("_calibration_round"))
    cases = {}
    for name, sizes in SIZES.items():
        conditions = {"calm": [run[name] for run in calm], "loaded": [run[name] for run in loaded]}
        ratios = [sample["ratio"] for samples in conditions.values() for sample in samples]
        ratio_min, ratio_max = min(ratios), max(ratios)
        limit = growth_limit(name, ratio_min, ratio_max)
        floors = {}
        for size in map(str, sizes):
            floors[size] = {}
            for metric in METRICS:
                medians = [[sample["medians"][size][metric] for sample in samples]
                           for samples in conditions.values()]
                floors[size][metric] = max(max(group) / min(group) - 1 for group in medians)
        cases[name] = {
            "sizes": sizes, "observations": conditions, "comparison_floor": floors,
            "ratio_min": ratio_min, "ratio_max": ratio_max, "limit": limit,
        }
    return {"kind": "calibration", "schema": SCHEMA, "metadata": host, "rounds": rounds,
            "repeat": REPEAT, "cases": cases}


def compare(before, after, baseline):
    if any(run["kind"] != "microbench" or run["schema"] != SCHEMA for run in (before, after)):
        raise ValueError("unsupported schema or artifact type")
    if baseline["schema"] != SCHEMA or baseline["kind"] != "calibration":
        raise ValueError("calibration schema does not match")
    machine = before["metadata"]["machine"]
    if not machine or machine != after["metadata"]["machine"]:
        raise ValueError("machine differs")
    if not before["cases"] or before["cases"].keys() != after["cases"].keys():
        raise ValueError("cases differ or are empty")
    for name, sizes in before["cases"].items():
        other = after["cases"][name]
        ref = baseline["cases"][name]
        if set(sizes) != set(other) or set(sizes) != set(map(str, ref["sizes"])):
            raise ValueError(f"{name}: sizes differ")
        for size, measurements in sizes.items():
            slower = []
            comparisons = []
            for metric in METRICS:
                _stats([measurements["cold"][metric], other[size]["cold"][metric]])
                a = _stats(measurements[metric]["samples"])
                b = _stats(other[size][metric]["samples"])
                floor = ref["comparison_floor"][size][metric]
                threshold = max(a["median"] * floor, a["mad"] + b["mad"])
                delta = b["median"] - a["median"]
                if delta > threshold:
                    slower.append(metric)
                comparisons.append((metric, delta / a["median"], threshold / a["median"]))
            yield name, size, slower, comparisons


# A local path may hold spaces, so nothing after its start is kept.
_PATH = re.compile(r"(?<!\w)(?:[A-Za-z]:[\\/]|/)\S.*", re.DOTALL)


def _pipeline_sample(cli, report):
    import resource

    env = _env(LLM_PROVIDER="none", VISION_PROVIDER="none", HF_HUB_OFFLINE="1",
               TRANSFORMERS_OFFLINE="1", SKIP_HEAVY_MODELS="0", CVE_ENRICHMENT="0")
    with tempfile.TemporaryDirectory(prefix="ctiparsor-perf-") as directory:
        bundle = Path(directory) / "bundle.json"
        start = time.perf_counter()
        proc = subprocess.run(
            [sys.executable, cli, report, "--output", str(bundle), "--no-llm", "--policy", "none"],
            cwd=ROOT, env=env, capture_output=True, text=True, timeout=540, check=False,
        )
        wall = time.perf_counter() - start
        rss = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
        if proc.returncode:
            raise ValueError(f"pipeline CLI exited {proc.returncode} without a valid bundle")
        if not bundle.is_file():
            raise ValueError("pipeline CLI did not write a bundle")

    _, marker, table = proc.stdout.partition("  Étapes :\n")
    stages = {}
    for line in table.splitlines():
        # main.py writes fixed-width columns; reason and counts share the last column.
        if not line.startswith("    "):
            break
        stage, status = line[4:9].strip(), line[36:45].strip()
        if not re.fullmatch(r"[1-5][a-z]*", stage) or status not in {"ran", "skipped", "failed", "degraded"}:
            raise ValueError("invalid pipeline stage summary")
        reason = line[45:].split(" — ", 1)[0].strip()
        if stage in stages or (status != "ran" and not reason):
            raise ValueError("invalid pipeline stage summary")
        stages[stage] = {"stage": stage, "status": status, "reason": _PATH.sub("<local path>", reason)}
    if not marker or not {"1", "2", "3", "4", "5"} <= stages.keys():
        raise ValueError("pipeline CLI did not report all core stages")
    if "\n  [OK (validation skipped" in table:
        stages["5"].update(status="degraded", reason="STIX schemas missing")
    return {"wall_seconds": wall, "peak_child_rss_kib": rss,
            "unavailable": [row for row in stages.values() if row["status"] != "ran"]}


def pipeline(report, repeat):
    if not report.is_file():
        raise ValueError("report must be a local file")
    host = metadata()
    samples = [_worker("_pipeline_sample", PIPELINE_CLI, report.resolve()) for _ in range(repeat + 1)]
    return {"kind": "pipeline", "schema": SCHEMA, "metadata": host, "llm_provider": "none",
            "status": "incomplete" if any(sample["unavailable"] for sample in samples) else "complete",
            "cold": samples[0], "warm": samples[1:]}


def _positive(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be positive")
    return number


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    micro = commands.add_parser("run", help="run the synthetic microbench")
    micro.add_argument("--case", choices=SIZES, action="append")
    micro.add_argument("--repeat", type=_positive, default=REPEAT)
    reference = commands.add_parser("calibrate", help="measure noise and CPU growth under two loads")
    reference.add_argument("--rounds", type=_positive, required=True)
    recipe = commands.add_parser("pipeline", help="measure the offline repository CLI with local models")
    recipe.add_argument("--report", type=Path, required=True)
    recipe.add_argument("--repeat", type=_positive, default=REPEAT)
    for command in (micro, reference, recipe):
        command.add_argument("--out", type=Path, required=True)
    comparison = commands.add_parser("compare", help="compare two microbench artifacts")
    comparison.add_argument("before", type=Path)
    comparison.add_argument("after", type=Path)

    args = parser.parse_args(argv)
    try:
        if args.command == "compare":
            results = list(compare(read_json(args.before), read_json(args.after), read_json(BASELINE)))
            for name, size, slower, metrics in results:
                status = "slower (" + ", ".join(slower) + ")" if slower else "no measurable difference"
                details = "; ".join(f"{metric}: {delta:+.1%}, threshold {limit:.1%}"
                                    for metric, delta, limit in metrics)
                print(f"{name} {size}: {status}; {details}")
            return int(any(slower for _, _, slower, _ in results))
        if args.command == "run":
            data = run(dict.fromkeys(args.case or SIZES), args.repeat)
        elif args.command == "calibrate":
            if args.rounds < 2:
                raise ValueError("calibration needs at least two rounds to measure variation")
            data = calibrate(args.rounds)
        else:
            if args.report.resolve() == args.out.resolve():
                raise ValueError("the report and output must be different files")
            data = pipeline(args.report, args.repeat)
        write_json(args.out, data)
        return 0
    except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError,
            subprocess.TimeoutExpired) as exc:
        label = "not comparable" if args.command == "compare" else args.command
        print(f"{label}: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
