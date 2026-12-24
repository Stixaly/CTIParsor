#!/usr/bin/env python3
"""What sharing one MentionIndex between the names of a report saves (#1411).

    python scripts/bench_mentions.py [--rounds 5] [--out result.json]

Synthetic reports of three sizes, 50 malware names each.  Two measurements:

- locating the names: one index per name, then one shared index, in turn (AB, BA,
  ...), each round building its own.  The mentions must be the same.  A revision
  without the shared index only has the first;
- a whole report through the pipeline, its LLM replaced by a fixed answer that
  names them.  The names are then located by Stages 3 to 4 as they are in service.
  To compare two revisions, run this script in a checkout of each, in turn and
  with one round each time: one after the other, they do not see the same load.

CPU time is the process's.  Memory is the peak of what Python allocated during one
more call, measured apart: tracing slows the code down.
"""
from __future__ import annotations

import argparse
import inspect
import json
import os
import random
import statistics
import sys
import time
import tracemalloc
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

_SYLLABLES = ("bra", "dok", "fel", "gur", "hix", "jom", "kav", "lun", "mip", "nor", "pez", "quo", "rys", "tak", "vul")
_RNG = random.Random(1411)
NAMES = ["".join(_RNG.sample(_SYLLABLES, 4)).capitalize() for _ in range(50)]
SIZES = (10_000, 21_000, 105_000)


def report(size: int) -> str:
    """About `size` characters; each name is there at least twice, evenly spread,
    after an accent, an astral character and a defanged address."""
    lines, n = ["Été 𝒜 — first seen at evil[.]example.com."], 0
    length = len(lines[0])
    while length < size or n < 2 * len(NAMES):
        line = f"The operators ran {NAMES[n % len(NAMES)]} on host {n} and removed its traces afterwards."
        if n % 10 == 9:          # an indicator in every chunk: Stage 3 skips a chunk without one
            line += f" It called c{n}[.]example.com."
        lines.append(line)
        length += len(line) + 2
        n += 1
    return "\n\n".join(lines)


class Built:
    """Counts the lowered views built: one per index that located something."""

    def __enter__(self):
        from pipeline import object_mentions

        self.count = 0
        real = object_mentions._lower_with_map

        def counted(text):
            self.count += 1
            return real(text)

        self._patch = patch.object(object_mentions, "_lower_with_map", counted)
        self._patch.start()
        return self

    def __exit__(self, *exc):
        self._patch.stop()


def cpu(call) -> tuple[float, object]:
    start = time.process_time()
    result = call()
    return time.process_time() - start, result


def peak(call) -> int:
    tracemalloc.start()
    try:
        call()
        return tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


def locating(text: str, rounds: int) -> dict:
    from pipeline.object_mentions import MentionIndex, entity_mentions

    def alone():
        return [entity_mentions(text, name) for name in NAMES]

    def shared():
        index = MentionIndex(text)
        return [entity_mentions(text, name, index=index) for name in NAMES]

    variants = {"one_per_name": alone}
    if "index" in inspect.signature(entity_mentions).parameters:
        variants["shared"] = shared
    times: dict[str, list[float]] = {name: [] for name in variants}
    results = {name: call() for name, call in variants.items()}       # warm, and compared
    if results["one_per_name"] != results.get("shared", results["one_per_name"]):
        raise SystemExit("the shared index gives other mentions")
    for i in range(rounds):
        for name in sorted(variants, reverse=bool(i % 2)):
            times[name].append(cpu(variants[name])[0])
    out = {"mentions": sum(len(m) for m in results["one_per_name"])}
    for name, call in variants.items():
        with Built() as built:
            call()
        out[name] = {"cpu_ms": round(statistics.median(times[name]) * 1000, 2),
                     "cpu_ms_all": [round(t * 1000, 2) for t in times[name]],
                     "peak_mib": round(peak(call) / 2**20, 2), "indexes": built.count}
    return out


def whole_report(text: str, rounds: int) -> dict:
    from pipeline import stage3_llm
    from pipeline.orchestrator import Document, RunOptions, run_document

    answer = json.dumps({"malware_families": NAMES, "threat_actors": [], "tools": [],
                         "relationships": [], "ttps": []})
    options = RunOptions(consensus=False, document_relations=True, verify_relationships=False,
                         verify_ttps=False, llm_parallelism=1, disabled=frozenset({"2f"}))

    def run():
        with patch.object(stage3_llm, "_provider_ready", lambda provider=None: True), \
                patch.object(stage3_llm, "_call_llm", lambda *a, **k: answer):   # nothing is sent
            return run_document(Document(text=text, original_filename="bench.txt", tlp_level="CLEAR"), options)

    first = run()
    named = sum(o.type == "malware" for o in first.bundle.objects)
    if named != len(NAMES):
        raise SystemExit(f"{named} malware objects instead of {len(NAMES)}")
    times = [cpu(run)[0] for _ in range(rounds)]
    with Built() as built:
        run()
    return {"cpu_s": round(statistics.median(times), 3), "cpu_s_all": [round(t, 3) for t in times],
            "peak_mib": round(peak(run) / 2**20, 1), "indexes": built.count,
            "chunks": len(first.chunks)}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    os.environ["SKIP_HEAVY_MODELS"] = "1"
    os.environ["PYTHON_DOTENV_DISABLED"] = "1"
    result = {}
    for size in SIZES:
        text = report(size)
        result[len(text)] = {"locating": locating(text, args.rounds),
                             "whole_report": whole_report(text, args.rounds)}
    rendered = json.dumps(result, indent=2)
    print(rendered)
    if args.out:
        args.out.write_text(rendered + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
