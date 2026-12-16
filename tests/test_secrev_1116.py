"""Security review of feature 1116 — denial of service on the archive path.

`_count_central_directory_entries` read `cd_size` bytes as declared in the
EOCD record — a 4-byte field the document controls.  A 145-byte .docx claiming
a 256 MiB central directory made it allocate the whole 256 MiB (measured with
tracemalloc) before reading a single real byte; with a 50 MB upload allowed, a
lying EOCD (up to 4 GiB, or 8 bytes in the ZIP64 record) is a memory-DoS on the
worker.  The central directory lives inside the file, so reading more than the
file's own size is never useful.
"""
from __future__ import annotations

import struct
import tracemalloc
import zipfile

from pipeline import stage1_ingestion as s1


def test_a_lying_central_directory_size_is_not_allocated(tmp_path):
    path = tmp_path / "lying.docx"
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("word/document.xml", "<w:document/>")
    raw = bytearray(path.read_bytes())
    i = raw.rfind(b"PK\x05\x06")
    assert i >= 0
    struct.pack_into("<I", raw, i + 12, 256 * 1024 * 1024)   # cd_size lies: 256 MiB
    path.write_bytes(bytes(raw))

    tracemalloc.start()
    try:
        count = s1._count_central_directory_entries(path, path.stat().st_size)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert count >= 1
    assert peak < 16 * 1024 * 1024, f"counting the central directory allocated {peak} bytes"
