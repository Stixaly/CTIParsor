"""Presentation stability of entities and citations (#1393): the bench's variants as tests.

Each variant must give the same bundle in both presentations.  A variant marked with
a known defect must still reproduce it, and must not conform without its mark: once
fixed, the mark goes.  One is marked now, the table column of #1376: #1390 and #1391 were
fixed by #1428, #1392 after them, and `test_presentation_gives_the_same_bundle` covers them.
"""
from __future__ import annotations

import dataclasses
import logging
import socket

import psycopg
import pytest

import api.db as db
from evaluation import stability as st
from pipeline import host_artifacts, overrides, stage2_extraction
from pipeline.orchestrator import STAGES, Document, RunOptions, run_document

CONFORMING = [v for v in st.VARIANTS if v.known_issue is None]
KNOWN = [v for v in st.VARIANTS if v.known_issue is not None]
HOST_TEXT = "The malware created the mutex Local\\SysMtx01 and ran cmd.exe /c whoami /all."
MUTEX = ("mutex", "Local\\SysMtx01")


def _variant(name: str) -> st.Variant:
    return next(v for v in st.VARIANTS if v.name == name)


def _unmarked(variant: st.Variant) -> st.Variant:
    """The variant as if its defect were fixed: no mark, nothing known to lose."""
    return dataclasses.replace(variant, known_issue=None, known_lost=frozenset())


@pytest.fixture
def no_database_no_network(monkeypatch):
    """Every database connection and every socket connection is refused; returns the attempts."""
    attempts: list[str] = []

    def refuse(name):
        def _refused(*args, **kwargs):
            attempts.append(name)
            raise ConnectionError(f"{name} refused by the test")
        return _refused

    monkeypatch.setattr(psycopg, "connect", refuse("psycopg.connect"))
    monkeypatch.setattr(socket.socket, "connect", refuse("socket.connect"))
    monkeypatch.setattr(db, "get_conn", refuse("api.db.get_conn"))
    monkeypatch.setattr(db, "DATABASE_URL", "postgresql://analyst@127.0.0.1:5432/ctiparsor")
    return attempts


@pytest.mark.parametrize("variant", CONFORMING, ids=[v.name for v in CONFORMING])
def test_presentation_gives_the_same_bundle(variant):
    diagnosis = st.compare(variant)
    assert diagnosis.status == "conforming", st.render(diagnosis)


def test_marked_defects_still_reproduce():
    """A loop, not a parametrization: with nothing marked, that would be a skip."""
    for variant in KNOWN:
        assert st.compare(variant).status == "known defect", variant.name
        assert st.compare(_unmarked(variant)).status != "conforming", variant.name


def test_1390_second_url_survives_in_one_chunk():
    """#1390 is fixed (#1428): in one chunk both /A and /a are extracted and exported."""
    diagnosis = st.compare(_variant("#1390 same chunk"))
    lost = [(c.pair, c.stage) for c in diagnosis.changes if c.kind == "lost" and c.pair]
    assert lost == []
    assert st.URL_A in diagnosis.var.export
    assert st.URL_LOWER_A in diagnosis.var.export
    assert diagnosis.status == "conforming", st.render(diagnosis)


def test_1390_both_urls_survive_in_two_chunks():
    base = st.snapshot(st.TWO_CHUNKS)
    assert base.chunks >= 2
    assert {st.URL_A, st.URL_LOWER_A} <= base.export
    assert st.snapshot(st.SAME_CHUNK).chunks == 1


@pytest.mark.parametrize("name", ["#1391 e-mail before the path", "#1391 e-mail after the path"])
def test_1391_path_survives_beside_an_email(name):
    """#1391 is fixed (#1428): the path beside an e-mail line is kept; only the e-mail is added."""
    diagnosis = st.compare(_variant(name))
    lost = [(c.pair, c.stage) for c in diagnosis.changes if c.kind == "lost" and c.pair]
    assert lost == []
    added = [(c.pair, c.stage, c.verdict) for c in diagnosis.changes if c.kind == "added" and c.pair]
    assert added == [(("email", "info@demo.example.com"), "ingestion", "licit")]
    assert diagnosis.status == "conforming", st.render(diagnosis)


def test_1392_defanged_domain_is_extracted_beside_the_technology_name():
    diagnosis = st.compare(_variant("#1392 defanged domain"))
    assert not diagnosis.missing
    assert {st.ASP_PAIR, ("domain", "demo.example.com")} <= diagnosis.var.export
    assert st.ASP_PAIR not in diagnosis.base.export


def test_a_fixed_1392_is_conforming_unmarked_and_stale_when_marked():
    variant = _variant("#1392 defanged domain")
    assert st.compare(variant).status == "conforming"
    marked = dataclasses.replace(variant, known_lost=frozenset({st.ASP_PAIR}), known_issue=1392)
    assert st.compare(marked).status == "stale mark"


def test_a_marked_value_that_is_missing_is_a_known_defect():
    variant = dataclasses.replace(_variant("#1392 defanged domain"),
                                  known_lost=frozenset({st.ASP_PAIR}), known_issue=1392)
    base = st.snapshot(variant.base)
    written = st.snapshot(variant.variant)
    lost = dataclasses.replace(written, **{
        stage: getattr(written, stage) - {st.ASP_PAIR} for stage in ("extraction", "merge", "export", "cited")})
    diagnosis = st.diagnose(variant, base, lost)
    assert diagnosis.status == "known defect"
    assert [(m.pair, m.verdict) for m in diagnosis.missing] == [(st.ASP_PAIR, "known")]
    assert "first absent at extraction" in diagnosis.missing[0].text


def test_marked_defect_that_loses_more_is_an_unexpected_difference():
    base_text = st.TWO_CHUNKS + "\n\n" + st.PLAIN_LINES[1]
    variant = st.Variant("#1390 and more", "two chunks put in one, C2 line lost too",
                         base_text, st.SAME_CHUNK,
                         expected=frozenset({st.URL_A, st.URL_LOWER_A, ("ipv4", "192.0.2.10"),
                                             ("email", "info@demo.example.com")}),
                         known_lost=frozenset({st.URL_LOWER_A}), known_issue=1390)
    diagnosis = st.compare(variant)
    assert diagnosis.status == "unexpected difference", st.render(diagnosis)
    assert diagnosis.status in st.FAILING
    unexpected = {c.pair for c in diagnosis.changes if c.verdict == "UNEXPECTED"}
    assert {("ipv4", "192.0.2.10"), ("email", "info@demo.example.com")} <= unexpected


def test_a_fixed_known_defect_with_its_mark_is_stale():
    variant = st.Variant("stale", "identical texts", st.PLAIN, st.PLAIN,
                         expected=st.PLAIN_EXPECTED, known_issue=999)
    assert st.compare(variant).status == "stale mark"


def test_an_unexpected_loss_is_a_failure():
    variant = st.Variant("loss", "text replaced", st.PLAIN, "Nothing is named here.",
                         expected=st.PLAIN_EXPECTED)
    diagnosis = st.compare(variant)
    assert diagnosis.status == "unexpected difference"
    assert len(diagnosis.missing) == len(st.PLAIN_EXPECTED)


def test_a_type_change_keeps_every_loss_and_addition():
    base = st.snapshot(st.PLAIN)
    var = dataclasses.replace(
        base,
        extraction=(base.extraction - {("ipv4", "192.0.2.10")}) | {("domain", "192.0.2.10")},
        merge=(base.merge - {("ipv4", "192.0.2.10")}) | {("domain", "192.0.2.10")},
        export=(base.export - {("ipv4", "192.0.2.10")}) | {("domain", "192.0.2.10")},
    )
    diagnosis = st.diagnose(st.Variant("type", "ipv4 becomes domain", st.PLAIN, st.PLAIN), base, var)
    kinds = [(c.kind, c.subject) for c in diagnosis.changes if c.pair]
    assert ("lost", "ipv4 192.0.2.10") in kinds
    assert ("added", "domain 192.0.2.10") in kinds
    assert [c.subject for c in diagnosis.changes if c.kind == "type"] == ["192.0.2.10: ipv4 -> domain"]
    assert diagnosis.status == "unexpected difference"


def test_a_merged_value_missing_from_the_export_is_lost_there():
    base = st.snapshot(st.SCO_TEXT)
    var = dataclasses.replace(base, export=frozenset(), patterns=frozenset(), cited=frozenset())
    variant = st.Variant("no export", "export emptied", st.SCO_TEXT, st.SCO_TEXT, expected=st.SCO_EXPECTED)
    diagnosis = st.diagnose(variant, base, var)
    lost = {c.pair: c.stage for c in diagnosis.changes if c.kind == "lost" and c.pair}
    assert st.SCO_EXPECTED <= set(lost)
    assert {lost[pair] for pair in st.SCO_EXPECTED} == {"export"}
    assert diagnosis.status == "unexpected difference"


def test_hash_ipv6_and_mac_reach_the_export():
    assert st.SCO_EXPECTED <= st.snapshot(st.SCO_TEXT).export


def test_a_url_without_scheme_is_exported_only_as_its_whole_value():
    base = st.snapshot("Host demo.example.com/guide2 only.")
    snap = dataclasses.replace(base, export=frozenset(),
                               patterns=frozenset({"[url:value LIKE '%://demo.example.com/guide2%']"}))
    assert st._present(snap, ("url", "demo.example.com/guide2"))["export"] is True
    assert st._present(snap, ("url", "demo.example.com/guide"))["export"] is False


def test_a_domain_quoted_only_by_a_url_pattern_is_not_exported():
    base = st.snapshot("Host demo.example.com/guide only.")
    snap = dataclasses.replace(base, export=frozenset(),
                               patterns=frozenset({"[url:value LIKE '%://demo.example.com/guide%']"}))
    assert st._present(snap, ("domain", "demo.example.com"))["export"] is False


def test_the_chunk_limit_variant_really_has_several_chunks():
    variant = _variant("chunk limit")
    assert st.snapshot(variant.base).chunks == 1
    assert st.snapshot(variant.variant).chunks >= 2


def test_negation_changes_the_meaning_and_the_output():
    affirmed = st.names_kept(st.NEGATION_AFFIRMED, ("Emotet",))
    denied = st.names_kept(st.NEGATION_DENIED, ("Emotet",))
    assert affirmed == frozenset({"Emotet"})
    assert denied == frozenset()
    _, differs = st.render_negation()
    assert differs


def test_a_quote_missing_from_the_text_is_an_error():
    with pytest.raises(st.CitationNotFound):
        st.locate_citation("Emotet was deployed.", "We observed Mimikatz in the intrusion.")


def test_a_quote_joined_across_a_line_break_is_found():
    st.locate_citation("WellMess was downloaded.", "Header\nWellMess was\ndownloaded.")


def test_the_host_artifact_switch_changes_a_raw_run(monkeypatch):
    options = RunOptions(disabled=frozenset(STAGES) - st.RUN_STAGES)
    monkeypatch.setenv("EXTRACT_HOST_ARTIFACTS", "0")
    off = {(e.entity_type.value, e.value) for e in run_document(Document(text=HOST_TEXT), options).entities}
    monkeypatch.setenv("EXTRACT_HOST_ARTIFACTS", "1")
    on = {(e.entity_type.value, e.value) for e in run_document(Document(text=HOST_TEXT), options).entities}
    assert MUTEX not in off
    assert MUTEX in on


def test_snapshot_ignores_the_host_artifact_switch(monkeypatch):
    st.snapshot.cache_clear()
    monkeypatch.setenv("EXTRACT_HOST_ARTIFACTS", "0")
    off = st.snapshot(HOST_TEXT)
    st.snapshot.cache_clear()
    monkeypatch.setenv("EXTRACT_HOST_ARTIFACTS", "1")
    on = st.snapshot(HOST_TEXT)
    assert off == on
    assert MUTEX not in on.merge


def test_isolation_is_put_back_when_the_run_raises(monkeypatch):
    before = (stage2_extraction._nlp, host_artifacts.enabled, overrides._load_active)

    def failing_run(*args, **kwargs):
        raise RuntimeError("run failed on purpose")

    monkeypatch.setattr(st, "run_document", failing_run)
    with pytest.raises(RuntimeError):
        st.snapshot("A text no other test reads, 1393.")
    assert (stage2_extraction._nlp, host_artifacts.enabled, overrides._load_active) == before


def test_snapshot_reads_no_database_and_no_network(no_database_no_network, caplog):
    with caplog.at_level(logging.WARNING):
        result = st.snapshot("Host demo.example.com/neverseen1393 and 192.0.2.77.")
    assert no_database_no_network == []
    assert ("domain", "demo.example.com") in result.export
    assert not any("unreadable" in r.getMessage() for r in caplog.records)


def test_the_refusal_is_real_outside_the_isolation(no_database_no_network):
    with pytest.raises(ConnectionError):
        overrides._read_active()
    assert no_database_no_network == ["api.db.get_conn"]


def test_main_cuts_the_pipeline_logs_and_restores_the_level(capsys):
    st.snapshot.cache_clear()
    before = logging.root.manager.disable
    assert st.main() == 0
    out = capsys.readouterr().out
    assert "[INFO" not in out and "[WARNING" not in out
    assert "negation witness" in out
    assert logging.root.manager.disable == before


def test_1376_a_spaced_name_without_bounds_gives_no_fragment():
    diagnosis = st.compare(_variant("#1376 spaced file names without bounds"))
    assert st.SPACED_PAIRS <= diagnosis.base.export
    assert not [pair for pair in diagnosis.var.export if pair[0] == "file"]


def test_1376_a_fragment_of_a_name_is_an_unexpected_difference():
    variant = _variant("#1376 spaced file names without bounds")
    var = st.snapshot(variant.variant)
    fragment = frozenset({("file", "Pack.exe")})
    var = dataclasses.replace(var, extraction=var.extraction | fragment, merge=var.merge | fragment,
                              export=var.export | fragment)
    assert st.diagnose(variant, st.snapshot(variant.base), var).status == "unexpected difference"
