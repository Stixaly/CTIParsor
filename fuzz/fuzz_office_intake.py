"""Fuzz the office readers of Stage 1 — PPTX / XLSX / CSV, the attacker's input
(#1025, ADR-0081 / ADR-0113).

ingest() on a temp file: only a ValueError — a corrupt, oversized or refused
file — may come out, never another exception, and libFuzzer's -timeout and
-rss_limit_mb catch an input that makes the reader slow or huge (a zip bomb is
refused on the archive's declared sizes alone, before anything is inflated).
The last byte of the input picks the extension; the rest is the file's content.

    python fuzz/fuzz_office_intake.py -max_total_time=60 -timeout=10 <corpus dir>
"""
import os
import sys
import tempfile

import _harness  # noqa: F401  (path, quiet logs, no heavy models)
import atheris

with atheris.instrument_imports():
    from pipeline.stage1_ingestion import ingest

_SUFFIXES = (".pptx", ".xlsx", ".csv")


def TestOneInput(data: bytes) -> None:
    if not data:
        return
    suffix = _SUFFIXES[data[-1] % len(_SUFFIXES)]
    fd, path = tempfile.mkstemp(suffix=suffix)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data[:-1])
        text = ingest(path)
        assert isinstance(text, str)
    except ValueError:
        pass          # a corrupt or refused file is the clean error
    finally:
        os.unlink(path)


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
