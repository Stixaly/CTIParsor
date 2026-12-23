"""Tests for wrapped SHA-256 hashes in tables and sections (#1375).

Covers:
  - multi-row Markdown tables with a `Sha256` column header past the 200-char window
  - markitdown-broken rows (separator lines, empty cells, trailing tokens)
  - section-heading fallback without Markdown tables (reset at next heading)
  - document-wide corroboration from unsplit hashes elsewhere in the report or chunk
  - chunk-boundary and overlap safety via `document_hash_context`
  - real stacked MD5 pairs kept as MD5s (under MD5 header, no header, distant prose SHA-256)
  - multi-algorithm tables (`| MD5 | SHA-256 |`), non-file labels (#973), and linearity
"""
from __future__ import annotations

import time

from models.schemas import EntityType
from pipeline.stage2_extraction import (
    _extract_hashes_regex,
    document_hash_context,
    extract_entities,
)


def _sha256(seed: int) -> str:
    return f"{seed:02x}" * 32


def _md5(seed: int) -> str:
    return f"{seed:02x}" * 16


def _by_type(entities) -> tuple[set[str], set[str]]:
    md5s = {e.value for e in entities if e.entity_type == EntityType.MD5}
    sha256s = {e.value for e in entities if e.entity_type == EntityType.SHA256}
    return md5s, sha256s


def test_five_row_sha256_markdown_table_past_200_chars() -> None:
    expected = [_sha256(i) for i in range(1, 6)]
    rows = ["| File | Description | Sha256 |", "| --- | --- | --- |"]
    for i, h in enumerate(expected, 1):
        rows.append(f"| sample_{i}.exe | Dropper payload number {i} in archive | {h[:32]}\n{h[32:]} |")
    text = "\n".join(rows) + "\n"

    md5s, sha256s = _by_type(_extract_hashes_regex(text))
    assert sha256s == set(expected)
    assert md5s == set()


def test_ten_row_sha256_markdown_table_past_1000_chars() -> None:
    expected = [_sha256(i) for i in range(10, 20)]
    rows = ["| Sha256 | Component | Notes |", "| --- | --- | --- |"]
    for i, h in enumerate(expected):
        rows.append(f"| {h[:32]}\n{h[32:]} | module_{i}.dll | Observed during lateral movement step {i} |")
    text = "\n".join(rows) + "\n"
    assert len(text) > 1000

    md5s, sha256s = _by_type(_extract_hashes_regex(text))
    assert sha256s == set(expected)
    assert md5s == set()


def test_markitdown_broken_table_rows_rejoin_sha256() -> None:
    h1, h2, h3, h4 = (_sha256(i) for i in (21, 22, 23, 24))
    text = "\n".join([
        "| Name | Type | Sha256 |",
        "| --- | --- | --- |",
        # Case 1: first half in cell, separator border, second half pipeless
        f"| drop1.exe | binary | {h1[:32]} |",
        "| --- | --- | --- |",
        f"{h1[32:]}",
        # Case 2: first half pipeless (with filename separator), empty cell + separator border, second half in cell
        f"row2_sample.exe {h2[:32]}",
        "| loader_component | stage2_payload_description | |",
        "| --- | --- | --- |",
        f"| | continuation | {h2[32:]} |",
        # Case 3: first half pipeless with text, then second half in Sha256 column + trailing hex noise
        f"binary_row_three {h3[:32]}",
        f"| row3 | desc | {h3[32:]} ab |",
        # Case 4: repeated header-free border row + tiny hex tokens in adjacent columns
        f"| ad | 10 | {h4[:32]} |",
        "| --- | --- | --- |",
        f"{h4[32:]}",
    ]) + "\n"

    md5s, sha256s = _by_type(_extract_hashes_regex(text))
    assert sha256s == {h1, h2, h3, h4}
    assert md5s == set()


def test_section_heading_fallback_and_reset_on_next_heading() -> None:
    sha_rows = [_sha256(i) for i in range(30, 34)]
    md5_a, md5_b = _md5(0xA1), _md5(0xA2)
    text = "\n".join([
        "Sha256 Hashes",
        *[f"sample_{i}.bin " + "padding text " * 6 + f"\n{h[:32]}\n{h[32:]}" for i, h in enumerate(sha_rows)],
        "",
        "## MD5 Hashes",
        f"{md5_a}\n{md5_b}",
    ]) + "\n"

    md5s, sha256s = _by_type(_extract_hashes_regex(text))
    assert sha256s == set(sha_rows)
    assert md5s == {md5_a, md5_b}


def test_neutral_heading_clears_prior_sha256_section_label() -> None:
    sha = _sha256(40)
    md5_a, md5_b = _md5(0xB1), _md5(0xB2)
    text = "\n".join([
        "## SHA-256 Hashes",
        f"{sha[:32]}\n{sha[32:]}",
        "",
        "## Other Indicators",
        f"{md5_a}\n{md5_b}",
    ]) + "\n"

    md5s, sha256s = _by_type(_extract_hashes_regex(text))
    assert sha256s == {sha}
    assert md5s == {md5_a, md5_b}


def test_unlabelled_table_corroborated_by_intact_hash_elsewhere() -> None:
    sha_a, sha_b = _sha256(50), _sha256(51)
    text = "\n".join([
        "| File | Hash |",
        "| --- | --- |",
        f"| a.exe | {sha_a[:32]}\n{sha_a[32:]} |",
        f"| b.exe | {sha_b[:32]} |",
        "| --- | --- |",
        f"{sha_b[32:]}",
        "",
        f"Earlier analysis observed {sha_a} and {sha_b} on disk.",
    ]) + "\n"

    md5s, sha256s = _by_type(_extract_hashes_regex(text))
    assert sha256s == {sha_a, sha_b}
    assert md5s == set()


def test_chunk_boundary_and_overlap_via_document_hash_context() -> None:
    h1, h2 = _sha256(60), _sha256(61)
    doc = "\n".join([
        "| File | Sha256 |",
        "| --- | --- |",
        f"| one.exe | {h1[:32]}\n{h1[32:]} |",
        f"| two.exe | {h2[:32]}\n{h2[32:]} |",
    ]) + "\n"
    chunk1 = "| File | Sha256 |\n| --- | --- |\n"
    chunk2 = f"| one.exe | {h1[:32]}\n{h1[32:]} |\n| two.exe | {h2[:32]}\n{h2[32:]} |\n"
    # Overlap chunk starts with only the orphaned second half of h2.
    chunk3 = f"{h2[32:]}\nEnd of report.\n"

    found = []
    with document_hash_context(doc):
        for chunk in (chunk1, chunk2, chunk3):
            found.extend(extract_entities(chunk, host_artifacts=False))

    md5s, sha256s = _by_type(found)
    assert sha256s == {h1, h2}
    assert md5s == set()


def test_real_stacked_md5s_stay_two_md5s() -> None:
    md5_a, md5_b = _md5(0xC1), _md5(0xC2)
    # Under MD5 header
    md5s, sha256s = _by_type(_extract_hashes_regex(f"MD5\n{md5_a}\n{md5_b}\n"))
    assert md5s == {md5_a, md5_b} and sha256s == set()
    # With no header at all
    md5s, sha256s = _by_type(_extract_hashes_regex(f"{md5_a}\n{md5_b}\n"))
    assert md5s == {md5_a, md5_b} and sha256s == set()
    # After a distant prose mention of SHA-256 (> 200 chars)
    prose = "The report discusses SHA-256 verification. " + "Additional context about the intrusion. " * 10
    md5s, sha256s = _by_type(_extract_hashes_regex(f"{prose}\n{md5_a}\n{md5_b}\n"))
    assert md5s == {md5_a, md5_b} and sha256s == set()


def test_multi_algorithm_table_keeps_md5_and_sha256_columns_separate() -> None:
    md5_a, md5_b = _md5(0xD1), _md5(0xD2)
    sha = _sha256(70)
    text = "\n".join([
        "| MD5 | SHA-256 |",
        "| --- | --- |",
        f"| {md5_a} {md5_b} | {sha[:32]} {sha[32:]} |",
    ]) + "\n"

    md5s, sha256s = _by_type(_extract_hashes_regex(text))
    assert md5s == {md5_a, md5_b}
    assert sha256s == {sha}


def test_non_file_labels_stay_discarded() -> None:
    h = _sha256(80)
    text = f"imphash: {h[:32]}\nja3: {h[32:]}\n"
    md5s, sha256s = _by_type(_extract_hashes_regex(text))
    assert md5s == set() and sha256s == set()


def test_large_100_row_table_stays_linear() -> None:
    expected = [_sha256(i) for i in range(100, 200)]
    rows = ["| File | Sha256 |", "| --- | --- |"]
    for i, h in enumerate(expected):
        rows.append(f"| sample_{i}.bin | {h[:32]}\n{h[32:]} |")
    text = "\n".join(rows) + "\n"

    t0 = time.process_time()
    md5s, sha256s = _by_type(_extract_hashes_regex(text))
    elapsed = time.process_time() - t0

    assert sha256s == set(expected)
    assert md5s == set()
    assert elapsed < 2.0, f"100-row table took {elapsed:.2f}s"
