"""#1392 — "asp[.]net" is an indicator and "ASP.NET" a technology, through the whole chain.

Stage 2 tells them apart by how the report wrote the name, but Stage 1 refangs the
report before it is cut into chunks.  The spelling now follows each chunk.
"""
from __future__ import annotations

import pytest

from pipeline.orchestrator import STAGES, Document, RunOptions, run_document
from pipeline.stage1_ingestion import chunk_offsets, chunk_text
from pipeline.stage2_extraction import (
    _TECH_NAMES,
    defangs_a_technology,
    extract_entities,
    refang,
    refang_with_offsets,
)

PROSE = "The panel is written in ASP.NET and runs on IIS."
IOC = "The implant sends its beacon to asp[.]net every hour."
FILLER = "The operators moved laterally across the network of the victim during the night. " * 45


def _run(text: str):
    return run_document(Document(text=text),
                        RunOptions(disabled=frozenset(STAGES) - {"1", "2", "3r", "4"}))


def _named(result, value: str):
    return [e for e in result.entities if e.value.lower() == value]


def _bundle_domains(result) -> list[str]:
    return [o.value for o in result.bundle.objects if o.type == "domain-name"]


@pytest.mark.parametrize(("text", "found"), [
    ("Beacon to asp[.]net", True),
    ("Beacon to asp(.)net", True),
    ("Beacon to asp[dot]net", True),
    ("Built with asp.net", False),
    ("Built with ASP.NET", False),
    ("Beacon to demo[.]example.com", True),
    ("Beacon to demo.example.com", True),
])
def test_one_value_per_document(text, found):
    result = _run(text)
    value = refang(text).split()[-1].lower()
    assert [e.entity_type.value for e in _named(result, value)] == (["domain"] if found else [])
    assert _bundle_domains(result) == ([value] if found else [])


@pytest.mark.parametrize("parts", [(PROSE, IOC), (IOC, PROSE)])
@pytest.mark.parametrize("apart", [False, True])
def test_both_spellings_in_one_document(parts, apart):
    """In both orders, in one chunk or on two sides of a chunk limit: the domain is
    kept once, cited where it was written defanged and nowhere else."""
    text = ("\n\n" + (FILLER + "\n\n") * (2 if apart else 0)).join(parts) + "\n\nEnd.\n\nEnd."
    result = _run(text)
    assert (len(result.chunks) > 1) is apart
    [entity] = _named(result, "asp.net")
    [mention] = entity.mentions
    assert result.text[mention.start:mention.end] == "asp.net"      # not "ASP.NET"
    assert mention.sentence == refang(IOC)
    assert "beacon" in entity.context
    assert "IIS" not in entity.context
    assert _bundle_domains(result) == ["asp.net"]
    assert result.outcome("2").details["discarded_iocs"].get("technology_name", 0) >= 1


def test_the_offsets_hold_after_many_replacements():
    """Each replacement shortens the text; each mention still falls on its name."""
    lines = [f"Beacon {i} to hxxps://c{i}[.]example[.]com/a then node.js" for i in range(40)]
    result = _run("Été 𝒜 — " + "\n\n".join(lines) + "\n\nBeacon to asp[.]net and ASP.NET pages.")
    [entity] = _named(result, "asp.net")
    assert [result.text[m.start:m.end] for m in entity.mentions] == ["asp.net"]
    assert _named(result, "node.js") == []


def test_a_name_written_on_a_chunk_limit():
    """A text with no line to cut at is sliced anywhere: the overlap holds the name whole."""
    before = "x" * 2990 + " "
    result = _run(before + "beacon to asp[.]net " + "y" * 3000)
    assert len(result.chunks) > 1
    assert len(_named(result, "asp.net")) == 1


def test_the_stored_spelling_is_read_by_the_direct_call_too():
    assert [e.value for e in extract_entities("asp[.]net and ASP.NET")] == ["asp.net"]
    refanged, offsets = refang_with_offsets("asp[.]net")
    assert extract_entities(refanged) == []
    assert [e.value for e in extract_entities(refanged, source=("asp[.]net", offsets))] == ["asp.net"]


def test_a_short_title_before_a_long_paragraph():
    """The title is shorter than the overlap: the next chunk starts where it starts."""
    paragraph = (FILLER + IOC + " " + FILLER)[2200:5200].strip()
    assert IOC in paragraph and len(paragraph) > 2995
    result = _run(f"Short.\n\n{paragraph}\n\nend\n\nend")
    assert result.chunks[1].startswith("Short.")
    assert len(_named(result, "asp.net")) == 1


@pytest.mark.parametrize(("written", "expected"), [
    ("asp[.]net", True), ("ASP.NET then asp(.)net", True),
    ("ASP.NET and evil[.]example.com", False), ("nothing", False), ("", False),
])
def test_the_spelling_is_followed_only_when_such_a_name_is_defanged(written, expected):
    assert defangs_a_technology(written, refang(written)) is expected
    assert not expected or _run(written).source is None        # released after Stage 2


@pytest.mark.parametrize("text", [
    "a b\n\n\n\n  c d \n\n e f\n\n" + "word " * 1500 + "\n\nend\n\nend",
    "\n".join(f"line {i} \t of text" for i in range(900)),
    "abcdefghij" * 900,
    "é𝒜 " * 2500,
    "Title line\n\n" + "".join(f"w{i} " for i in range(1500)) + "\n\nend\n\nend",
    "\ufeffTitle\n\n" + "x" * 2995 + "\n\nend\n\nend",
    "",
])
def test_chunk_offsets_give_each_character_of_each_chunk(text):
    chunks = chunk_text(text)
    for chunk, offsets in zip(chunks, chunk_offsets(text), strict=True):
        assert len(offsets) == len(chunk)
        assert all(text[o] == ch for ch, o in zip(chunk, offsets, strict=True) if not ch.isspace())


@pytest.mark.parametrize("count", [60, 131, 260, 400])
@pytest.mark.parametrize("separator", ["\n", "\n\n"])
def test_a_defanged_line_among_identical_ones(count, separator):
    """A chunk of repeated lines is found at several places: its own is the right one."""
    lines = ["Beacon to asp.net now."] * count
    for at in (0, count // 2, count - 1):
        written = [*lines]
        written[at] = "Beacon to asp[.]net now."
        result = _run(separator.join(written))
        assert len(_named(result, "asp.net")) == 1, at


def test_the_offsets_end_with_the_text():
    text = "same line\n" * 900
    chunks, offsets = chunk_text(text, 1000), chunk_offsets(text, 1000)
    assert len(chunks) == len(offsets) > 5
    assert offsets[0][0] == 0
    assert offsets[-1][-1] == len(text.rstrip()) - 1


def test_the_report_as_written_is_released_without_stage_2():
    result = run_document(Document(text=IOC), RunOptions(disabled=frozenset(STAGES) - {"1", "3r", "4"}))
    assert result.source is None


def test_the_names_are_lower_case():
    assert all(name == name.lower() for name in _TECH_NAMES)
