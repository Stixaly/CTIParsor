"""Bounds on what one report can make the pipeline allocate, parse or render."""
from __future__ import annotations

import hashlib
import io
import logging
import os
import random
import tracemalloc
from array import array
from types import SimpleNamespace

import pytest

from models.schemas import EntityType, RawEntity
from pipeline import baseline_stix as bs
from pipeline import inbox_drop, navigator_layer, regex_safety, render_limits, stage1f_figures
from pipeline import stage1_ingestion as s1
from pipeline import stage2_extraction as s2
from pipeline import stage4_stix_mapping as s4
from pipeline.bundle_ledger import MappingLedger
from pipeline.detection import yara_check
from pipeline.orchestrator import Document, RunOptions, run_document
from pipeline.stage3_llm import LLMEnrichmentResult

# ── The text kept after ingestion ────────────────────────────────────────────


def test_a_text_within_the_bound_is_left_alone(monkeypatch):
    monkeypatch.setenv("MAX_REPORT_CHARS", "1000")
    assert s1.cap_report_text("x" * 1000) == ("x" * 1000, None)


def test_a_longer_text_is_cut_at_a_line_end_and_the_cut_is_said(monkeypatch):
    monkeypatch.setenv("MAX_REPORT_CHARS", "1000")
    text = ("a" * 99 + "\n") * 30
    kept, cut = s1.cap_report_text(text)
    assert kept == text[:999] and cut is not None
    assert (cut.read, cut.total, cut.env) == (999, 3000, "MAX_REPORT_CHARS")
    assert s1.cap_report_text("b" * 2000)[0] == "b" * 1000      # no line end: cut at the bound


def test_stage_1_records_the_cut(monkeypatch, mock_llm):
    for module in ("pipeline.stage2c_ttp_semantic", "pipeline.stage2d_cyner", "pipeline.stage2e_gliner"):
        monkeypatch.setattr(f"{module}._SKIP_HEAVY", True)
    monkeypatch.setenv("MAX_REPORT_CHARS", "1000")
    text = "APT29 used SUNBURST against a ministry.\n" * 100
    result = run_document(Document(text=text), RunOptions(
        disabled=frozenset({"2f", "3"}), verify_relationships=False, verify_ttps=False,
        consensus=False, document_relations=False, llm_parallelism=1))
    assert len(result.text) <= 1000
    stage = next(s for s in result.stages if s.stage == "1")
    assert [p["bound"] for p in stage.partial_reads] == ["max_report_chars"]


# ── Offsets of the refanged text and of the chunks ───────────────────────────


def _reference_refang(text: str) -> tuple[str, list[int]]:
    def sub(pattern, repl, text, offsets):
        out, out_offsets, pos = [], [], 0
        for m in pattern.finditer(text):
            start, end = m.span()
            out.append(text[pos:start])
            out_offsets += offsets[pos:start]
            replacement = repl(m)
            out.append(replacement)
            out_offsets += [offsets[start]] * len(replacement)
            pos = end
        out.append(text[pos:])
        return "".join(out), out_offsets + offsets[pos:]

    once, offsets = sub(s2._DEFANG_PATTERN, s2._defang_repl, text, list(range(len(text))))
    return sub(s2._HALF_BRACKET_DOT, s2._half_bracket_repl, once, offsets)


_PIECES = ["evil[.]com", "hxxps://a[.]b/c", "me[@]x[.]org", "meow://h", "asp[.]net", " ", "\n", "\n\n",
           "\t", "\xa0", "é", "İ", "𝔸", "😀", "報告", "[dot]", "(.)", "10.0.0[.]1", "word"]


def _varied_texts():
    rng = random.Random(0)
    yield ""
    yield "𝔸" * 500
    for _ in range(40):
        yield "".join(rng.choice(_PIECES) for _ in range(rng.randrange(1, 300)))


def test_refang_offsets_are_compact_and_unchanged():
    for text in _varied_texts():
        live, offsets = s2.refang_with_offsets(text)
        expected_live, expected = _reference_refang(text)
        assert isinstance(offsets, array)
        assert (live, list(offsets)) == (expected_live, expected)


def test_chunk_offsets_are_compact_and_point_at_their_characters():
    for text in _varied_texts():
        chunks = s1.chunk_text(text, 500, 100)
        offsets = s1.chunk_offsets(text, 500, 100)
        for chunk, at in zip(chunks, offsets, strict=True):
            assert isinstance(at, array) and len(at) == len(chunk)
            assert all(text[i] == ch for ch, i in zip(chunk, at, strict=True) if not ch.isspace())


def test_offsets_memory_stays_under_twelve_bytes_a_character():
    text = "hxxp://evil[.]com/a and more words\n" * 3000
    tracemalloc.start()
    try:
        kept = s2.refang_with_offsets(text)
        current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert kept and current < 8 * len(text) and peak < 24 * len(text)


def test_one_build_refangs_the_report_once(monkeypatch):
    urls = [f"host{i}[.]example/path" for i in range(3)]
    report = "\n".join(f"The implant calls {u} every hour." for u in urls)
    entities = [RawEntity(value=f"host{i}.example/path", entity_type=EntityType.URL, confidence=1.0)
                for i in range(3)]
    calls = []
    real = s2.refang_with_offsets
    monkeypatch.setattr(s2, "refang_with_offsets", lambda text: calls.append(1) or real(text))
    bundle = s4.build_stix_bundle(entities, LLMEnrichmentResult(), "r", report_text=report)
    written = [o for o in bundle.objects if getattr(o, "type", "") == "indicator"
               and "x_ctiparsor_written" in o]
    assert len(written) == 3 and len(calls) == 1


# ── Page rendering ───────────────────────────────────────────────────────────


def _page(width, height, user_unit=None):
    attrs = {} if user_unit is None else {"UserUnit": user_unit}
    return SimpleNamespace(mediabox=(0, 0, width, height), page_obj=SimpleNamespace(attrs=attrs))


def test_render_resolution_fits_the_pixel_bound():
    assert render_limits.render_dpi(_page(595, 842), 300) == 300
    lower = render_limits.render_dpi(_page(2384, 3370), 300)           # A0
    assert 72 <= lower < 300
    assert (2384 * lower / 72) * (3370 * lower / 72) <= render_limits.MAX_RENDER_PIXELS
    assert render_limits.render_dpi(_page(14400, 14400), 300) is None
    assert render_limits.render_dpi(_page(595, 842, user_unit=1000), 300) is None
    assert render_limits.render_dpi(_page(1e9, 0.001), 300) is None


def _fake_pdf(monkeypatch, module, pages):
    class _Pdf(SimpleNamespace):
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    monkeypatch.setattr(module, "pdfplumber", SimpleNamespace(open=lambda path: _Pdf(pages=pages)))


def test_ocr_lowers_the_resolution_or_skips_a_page_and_says_so(monkeypatch, tmp_path):
    calls = []
    _fake_pdf(monkeypatch, s1, [_page(595, 842), _page(2384, 3370), _page(14400, 14400)])
    monkeypatch.setattr(s1, "_OCR_AVAILABLE", True)
    monkeypatch.setattr(s1, "convert_from_path",
                        lambda path, dpi, first_page, last_page: calls.append((first_page, last_page, dpi)) or [],
                        raising=False)
    with s1.ingestion_record():
        s1._read_pdf_ocr(tmp_path / "a.pdf")
        notes = s1.ingestion_notes()
    assert [(a, b) for a, b, _ in calls] == [(1, 1), (2, 2)]
    assert calls[0][2] == 300 and calls[1][2] < 300
    assert notes == ["large pages were read by OCR below 300 DPI", "pages too large to render were not read by OCR"]


def test_a_figure_on_a_huge_page_is_not_rendered(monkeypatch):
    def _never(*args, **kwargs):
        raise AssertionError("rendered")

    page = _page(14400, 14400)
    page.crop = lambda bbox: SimpleNamespace(to_image=_never)
    _fake_pdf(monkeypatch, stage1f_figures, [page])
    cand = stage1f_figures.FigureCandidate(page=1, bbox=(0, 0, 100, 100), area_ratio=0.1)
    with pytest.raises(stage1f_figures.FigureTooLarge):
        stage1f_figures.render_crop("a.pdf", cand)
    monkeypatch.setattr(stage1f_figures, "find_figures", lambda path: [cand])
    backend = SimpleNamespace(name="fake", model="m", max_concurrency=1, read_figure=_never)
    reads = stage1f_figures.read_figures("a.pdf", backend)
    assert [r.kind for _, r, _ in reads] == ["unread"]
    cut = stage1f_figures.figures_too_large_partial_read()
    assert cut is not None and (cut.read, cut.total) == (0, 1)


def test_a_figure_image_above_the_byte_bound_is_not_sent(monkeypatch):
    class _Image:
        def save(self, buf: io.BytesIO, format: str) -> None:
            buf.write(b"0" * 101)

    page = _page(595, 842)
    page.crop = lambda bbox: SimpleNamespace(to_image=lambda resolution: _Image())
    _fake_pdf(monkeypatch, stage1f_figures, [page])
    monkeypatch.setattr(stage1f_figures, "MAX_FIGURE_PNG_BYTES", 100)
    cand = stage1f_figures.FigureCandidate(page=1, bbox=(0, 0, 100, 100), area_ratio=0.1)
    with pytest.raises(stage1f_figures.FigureTooLarge):
        stage1f_figures.render_crop("a.pdf", cand)


# ── Quoted detection rules ───────────────────────────────────────────────────


def test_an_oversized_yara_rule_is_not_compiled():
    rule = 'rule big { strings: $a = "' + "a" * 70_000 + '" condition: $a }'
    status, error = yara_check.compile_status(rule)
    assert status == yara_check.TOO_LARGE and "longer than" in error
    ledger = MappingLedger()
    s4.build_stix_bundle([], LLMEnrichmentResult(), "r", report_text=rule + "\n", ledger=ledger)
    assert [e["reason"] for e in ledger.removed] == ["rule_too_large"]
    assert bs._rule_verdict("yara", rule)[0] == bs.RULE_TOO_LARGE


def test_rules_beyond_the_bound_are_neither_checked_nor_exported(monkeypatch):
    monkeypatch.setattr(s4, "_MAX_EMBEDDED_RULES", 3)
    yara = "\n".join(f'rule r{i} {{ strings: $a = "x{i}" condition: $a }}' for i in range(2))
    net = "\n".join(f'alert tcp any any -> any any (msg:"n{i}"; sid:{i};)' for i in range(2))
    sigma = "\n".join(f"title: s{i}\ndetection:\n  sel:\n    a: {i}\n  condition: sel" for i in range(2))
    ledger = MappingLedger()
    bundle = s4.build_stix_bundle([], LLMEnrichmentResult(), "r", report_text=f"{yara}\n{net}\n{sigma}\n",
                                  ledger=ledger)
    names = sorted(o.name for o in bundle.objects if getattr(o, "type", "") == "indicator")
    assert len(names) == 3 and not any("s0" in n or "s1" in n or "n1" in n for n in names)
    dropped = [e for e in ledger.entities if e.get("reason") == "rule_limit_reached"]
    assert [e["value"] for e in dropped] == ["3 quoted detection rules"]


# ── The file name and the Navigator comment ──────────────────────────────────


@pytest.mark.parametrize(("name", "expected"), [
    ("APT29 report_v2-final.pdf", "APT29 report_v2-final.pdf"),
    ("report [draft].pdf", "report \\[draft\\].pdf"),
    ("_b_\nc.pdf", "\\_b\\_ c.pdf"),
])
def test_the_file_name_is_escaped_in_the_external_reference(name, expected):
    entity = RawEntity(value="10.1.2.3", entity_type=EntityType.IPV4, confidence=1.0)
    bundle = s4.build_stix_bundle([entity], LLMEnrichmentResult(), "r", original_filename=name)
    report = next(o for o in bundle.objects if o.type == "report")
    description = next(r.description for r in report.external_references if r.source_name == "original_document")
    assert description == f"Original CTI report: {expected}"


def test_the_navigator_comment_is_defanged():
    pattern = {"type": "attack-pattern", "id": "attack-pattern--00000000-0000-4000-8000-000000000001",
               "external_references": [{"source_name": "mitre-attack", "external_id": "T1059"}],
               "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}],
               "description": "see https://x.example/a"}
    layer, _ = navigator_layer.build_layer(
        {"objects": [pattern]}, "enterprise-attack", "19.2", name="r", job_id="j",
        valid_tactics={"execution"}, domain_techniques={"T1059"})
    assert [t["comment"] for t in layer["techniques"] if "comment" in t] == ["see hxxps://x.example/a"]


# ── re2 and the inbox ────────────────────────────────────────────────────────


def test_a_missing_re2_is_said_once(monkeypatch, caplog):
    monkeypatch.setattr(regex_safety, "_RE2_AVAILABLE", False)
    monkeypatch.setattr(regex_safety, "_warned_no_re2", False)
    with caplog.at_level(logging.WARNING, logger="pipeline.regex_safety"):
        regex_safety.compile_pattern("a+")
        regex_safety.compile_pattern("b+")
    assert [r.levelno for r in caplog.records] == [logging.WARNING]


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX only")
def test_the_inbox_reads_only_a_regular_file(tmp_path):
    target = tmp_path / "secret.txt"
    target.write_text("x", encoding="utf-8")
    (tmp_path / "link.txt").symlink_to(target)
    os.mkfifo(tmp_path / "pipe.txt")
    assert inbox_drop._sha256_file(target)
    for name in ("link.txt", "pipe.txt"):
        with pytest.raises(OSError):
            inbox_drop._sha256_file(tmp_path / name)


def test_rules_outside_the_extraction_scope_are_listed_within_the_same_bound(monkeypatch):
    monkeypatch.setattr(s4, "_MAX_EMBEDDED_RULES", 2)
    sigma = "\n".join(f"title: s{i}\ndetection:\n  sel:\n    a: {i}\n  condition: sel" for i in range(5))
    ledger = MappingLedger()
    s4.build_stix_bundle([], LLMEnrichmentResult(), "r", report_text=sigma + "\n", ledger=ledger,
                         indicators=False)
    listed = [(e["value"], e["reason"]) for e in ledger.entities]
    assert listed == [("3 quoted detection rules", "rule_limit_reached"),
                      ("s0", "out_of_scope"), ("s1", "out_of_scope")]


def test_the_characters_handed_to_the_yaml_parser_are_bounded(monkeypatch):
    monkeypatch.setattr(s4, "_MAX_SIGMA_YAML_CHARS", 100)
    text = "".join(f"title: s{i}\ndetection:\n  sel:\n    a: {i}\n  condition: sel\n" for i in range(4))
    rules, skipped = s4._scan_embedded_sigma_rules(text)
    assert [doc["title"] for _, doc in rules] == ["s0"]
    assert skipped == [(f"s{i}", "rule_limit_reached") for i in (1, 2, 3)]


def test_a_page_read_below_300_dpi_is_said(monkeypatch, tmp_path):
    _fake_pdf(monkeypatch, s1, [_page(2384, 3370)])
    monkeypatch.setattr(s1, "_OCR_AVAILABLE", True)
    monkeypatch.setattr(s1, "convert_from_path", lambda *a, **k: [], raising=False)
    with s1.ingestion_record():
        s1._read_pdf_ocr(tmp_path / "a.pdf")
        assert s1.ingestion_notes() == ["large pages were read by OCR below 300 DPI"]


@pytest.mark.parametrize(("size", "batches"), [
    ((595, 842), [(1, 10)]),                                          # ten A4 pages stay one batch
    ((1500, 1530), [(1, 2), (3, 4), (5, 6), (7, 8), (9, 10)]),        # ten pages of about 40 Mpx
])
def test_an_ocr_batch_is_bounded_in_pixels(monkeypatch, tmp_path, size, batches):
    calls = []
    _fake_pdf(monkeypatch, s1, [_page(*size) for _ in range(10)])
    monkeypatch.setattr(s1, "_OCR_AVAILABLE", True)
    monkeypatch.setattr(s1, "convert_from_path",
                        lambda path, dpi, first_page, last_page: calls.append((first_page, last_page)) or [],
                        raising=False)
    s1._read_pdf_ocr(tmp_path / "a.pdf")
    assert calls == batches


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX only")
def test_a_claim_that_is_a_link_is_not_read_into_a_job(monkeypatch, tmp_path):
    from api import inbox

    target = tmp_path / "other.txt"
    target.write_text("some text", encoding="utf-8")
    claim = tmp_path / "claim.txt"
    claim.symlink_to(target)
    started = []
    monkeypatch.setattr(inbox, "_is_stored", lambda job_id: False)
    monkeypatch.setattr(inbox, "owner_id", lambda username: None)
    monkeypatch.setattr(inbox, "uploads_dir", lambda: tmp_path / "uploads")
    monkeypatch.setattr(inbox, "start_job", lambda *a, **k: started.append(a))
    monkeypatch.setattr(inbox, "refuse_if_disk_is_short", lambda: None)
    digest = hashlib.sha256(b"some text").hexdigest()
    with pytest.raises(inbox.EnqueueUnavailable):
        inbox.create_job(claim, {"sha256": digest, "original_name": "claim.txt", "tlp": "AMBER"})
    with pytest.raises(OSError):
        inbox._copy_source(claim, tmp_path / "uploads" / "x.txt", digest)
    assert not started
