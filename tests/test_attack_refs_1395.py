"""Bare ATT&CK group and software ids (#1395): pipeline/attack_refs.py.

Each rule of the issue has a test that fails without the module: the shape of a candidate, the
four ATT&CK contexts and what refuses them, the resolution against the bundled gazetteer, the name
clash, the merge, the deny row, the mention cap and the run.  The applicable fixtures of the
offline harness (evaluation/attack_id_resolver_eval.py) are replayed on the real module.
"""
from __future__ import annotations

import json
import re
import time

import pytest

from evaluation.attack_id_resolver_eval import build_synthetic_attack_id_fixtures
from models.schemas import EntityType, Mention, RawEntity
from pipeline import aliases, overrides, stage2b_gazetteer
from pipeline.attack_refs import find_attack_refs
from pipeline.object_mentions import MENTION_CAP
from pipeline.orchestrator import Document, RunOptions, run_document
from pipeline.stage2b_gazetteer import match_gazetteer_traced

TABLE_HEADER_ONLY = "| ATT&CK ID |\n| --- |\n"
TABLE = ("| ATT&CK ID | Analyst Note |\n| --- | --- |\n"
         "| G0007 | Observed during initial triage |\n| S0002 | Referenced in appendix |\n")


def _refs(text: str, known: list[RawEntity] | None = None):
    return find_attack_refs(text, known or [])


def _mids(created: list[RawEntity]) -> list[str]:
    return sorted(e.mitre_id for e in created)


def _spans(entity: RawEntity, text: str) -> list[str]:
    return [text[m.start:m.end] for m in entity.mentions]


# ── The candidate: a capital G or S and four digits, not glued to a word ─────────────────

def test_only_a_bare_capital_id_is_a_candidate():
    text = "ATT&CK group xG0007, G0007x, G0007_, G0007-, g0007 and G0007.1 were listed."
    created, counts = _refs(text)
    assert created == []
    assert (counts["found"], counts["no_context"]) == (0, 0)


def test_an_id_without_attack_context_is_ignored_and_counted():
    created, counts = _refs("Operation G0007 ran in 2019.")
    assert created == []
    assert (counts["found"], counts["no_context"], counts["examples"]) == (0, 1, [])


# ── Context 2a: a table cell under an ATT&CK header column ───────────────────────────────

def test_a_table_column_named_attack_gives_the_context():
    created, counts = _refs(TABLE)
    assert _mids(created) == ["G0007", "S0002"]
    assert {e.mitre_id: e.entity_type for e in created} == {
        "G0007": EntityType.THREAT_ACTOR, "S0002": EntityType.TOOL}
    assert counts["no_context"] == 0


def test_another_column_of_the_same_table_gives_no_context():
    created, counts = _refs("| ATT&CK ID | Note |\n| --- | --- |\n| S0002 | G0007 |\n")
    assert _mids(created) == ["S0002"]
    assert counts["no_context"] == 1


def test_a_table_without_an_attack_header_gives_no_context():
    created, counts = _refs("| Name | ID |\n| --- | --- |\n| Mimikatz | S0002 |\n")
    assert created == [] and counts["no_context"] == 1


# ── Context 2b: a run of ids only, under an ATT&CK ID header line ───────────────────────

def test_ids_alone_under_an_attack_id_header_are_resolved():
    created, _ = _refs("ATT&CK ID\nG0007\nS0002\n")
    assert _mids(created) == ["G0007", "S0002"]


def test_the_mitre_spelling_of_the_header_counts_too():
    created, _ = _refs("MITRE ATT&CK ID\nG0007\n")
    assert _mids(created) == ["G0007"]


def test_a_blank_line_ends_the_run():
    created, counts = _refs("ATT&CK ID\nG0007\n\nS0002\n")
    assert _mids(created) == ["G0007"]
    assert counts["no_context"] == 1


def test_ids_alone_without_the_header_have_no_context():
    created, counts = _refs("G0007\nS0002\n")
    assert created == [] and counts["no_context"] == 2


# ── Context 2c: a label on the same line, at most 40 characters before the id ────────────

def test_a_label_on_the_same_line_gives_the_context():
    created, _ = _refs("ATT&CK group G0007 and MITRE ATT&CK: S0002 were listed.")
    assert _mids(created) == ["G0007", "S0002"]


# The gap is measured from the end of the label to the start of the id: a space, the words, a space.
def test_a_label_gap_of_40_characters_is_still_in_context():
    created, _ = _refs("ATT&CK group" + " " + "x" * 38 + " G0007")
    assert _mids(created) == ["G0007"]


def test_a_label_gap_of_41_characters_is_out_of_context():
    created, counts = _refs("ATT&CK group" + " " + "x" * 39 + " G0007")
    assert created == [] and counts["no_context"] == 1


def test_another_attack_code_between_the_label_and_the_id_refuses_it():
    created, counts = _refs("ATT&CK group T1059 G0007")
    assert created == [] and counts["no_context"] == 1


# ── Context 2d: an official attack.mitre.org URL ─────────────────────────────────────────

def test_official_group_and_software_urls_give_the_context():
    created, _ = _refs("Reference: https://attack.mitre.org/groups/G0016/ and "
                       "http://attack.mitre.org/software/S0154")
    assert _mids(created) == ["G0016", "S0154"]


@pytest.mark.parametrize("url", [
    "https://evil.example/attack.mitre.org/groups/G0007",
    "https://attack.mitre.org.evil.example/software/S0002",
    "https://attack.mitre.org@evil.example/groups/G0007",
    "ftp://attack.mitre.org/groups/G0007",
    "https://attack.mitre.org/software/G0007",
    "https://attack.mitre.org/groups/S0002",
])
def test_a_spoofed_host_or_a_wrong_path_is_refused(url):
    # The label of the line does not rescue an id inside a URL that is not official.
    created, counts = _refs(f"MITRE ATT&CK copy at {url}")
    assert created == [] and counts["no_context"] == 1


# ── Resolution against the gazetteer of the release ──────────────────────────────────────

def test_a_resolved_id_becomes_an_entity_with_its_citation():
    text = "ATT&CK group G0007 was seen."
    created, counts = _refs(text)
    (entity,) = created
    assert (entity.value, entity.entity_type, entity.mitre_id) == ("APT28", EntityType.THREAT_ACTOR, "G0007")
    assert (entity.source, entity.confidence) == ("gazetteer", 0.92)
    assert entity.context.startswith("G0007 cited in the report; name from ATT&CK ")
    [mention] = entity.mentions
    assert text[mention.start:mention.end] in mention.sentence
    assert _spans(entity, text) == ["G0007"]
    assert counts["created"] == 1 and counts["found"] == 1


def test_an_unknown_id_abstains_and_is_given_as_an_example():
    created, counts = _refs("ATT&CK group G9999 was listed in an appendix.")
    assert created == []
    assert counts["unknown_id"] == 1
    assert counts["examples"][0]["id"] == "G9999" and counts["examples"][0]["reason"] == "unknown_id"


def test_an_id_the_index_no_longer_marks_as_deprecated_resolves_as_the_index_holds_it():
    # The gazetteer keeps no status: G0088 is in it, so it resolves (no deprecated_id here).
    created, _ = _refs("ATT&CK group G0088 appears in legacy records.")
    assert _mids(created) == ["G0088"]


def test_an_unreadable_index_abstains_as_index_unavailable(monkeypatch):
    monkeypatch.setattr(stage2b_gazetteer, "load_error", lambda: "gazetteer.json not found")
    created, counts = _refs("ATT&CK group G0007 and ATT&CK software S0002.")
    assert created == []
    assert counts["index_unavailable"] == 2 and counts["found"] == 2
    assert counts["examples"][0]["reason"] == "index_unavailable"


def test_no_id_in_the_text_gives_empty_counts():
    created, counts = _refs("Nothing to see here.")
    assert created == [] and counts["found"] == 0 and counts["examples"] == []


# ── Name clash (step 4) ──────────────────────────────────────────────────────────────────

def test_a_name_of_another_group_attached_to_the_id_is_a_clash():
    created, counts = _refs("ATT&CK group APT29 (G0007) targeted financial services.")
    assert created == []
    assert counts["name_mismatch"] == 1
    assert counts["examples"][0]["id"] == "G0007" and counts["examples"][0]["reason"] == "name_mismatch"


def test_a_name_of_another_group_in_the_same_table_row_is_a_clash():
    created, counts = _refs("| ATT&CK ID | Name |\n| --- | --- |\n| G0007 | APT29 |\n")
    assert created == [] and counts["name_mismatch"] == 1


@pytest.mark.parametrize("text", [
    "See [APT29](https://attack.mitre.org/groups/G0007) for details.",
    "MITRE ATT&CK lists APT29 (ID: G0007).",
    "MITRE ATT&CK lists APT29 [G0007].",
])
def test_a_link_or_a_bracket_after_another_name_is_a_clash(text):
    created, counts = find_attack_refs(text, [])
    assert created == [] and counts["name_mismatch"] == 1


@pytest.mark.parametrize("text", [
    "MITRE ATT&CK links APT29 and APT28 (G0007).",
    "| Group | Seen with | ATT&CK ID |\n|---|---|---|\n| APT28 | APT29 | G0007 |",
    "See [APT28](https://attack.mitre.org/groups/G0007) for details.",
])
def test_the_right_name_among_others_is_no_clash(text):
    created, counts = find_attack_refs(text, [])
    assert _mids(created) == ["G0007"] and counts["name_mismatch"] == 0


@pytest.mark.parametrize("row", ["| S0002 | Ping |", "| G0007 | Play |"])
def test_an_ordinary_word_of_the_row_is_no_clash(row):
    created, counts = find_attack_refs("| ATT&CK ID | Note |\n| --- | --- |\n" + row, [])
    assert len(created) == 1 and counts["name_mismatch"] == 0


@pytest.mark.parametrize(("text", "mids"), [
    ("| Name | ATT&CK ID |\n| --- | --- |\n| foo \\| S0002 | G0007 |", ["G0007"]),     # an escaped pipe
    ("| ATT&CK ID | Note |\n| --- | --- |\nG0007 | S0002", ["G0007"]),                  # no leading pipe
    ("ATT&CK ID | Note\n--- | ---\n| G0007 | S0002 |", ["G0007"]),
])
def test_the_columns_are_the_ones_markdown_reads(text, mids):
    assert _mids(find_attack_refs(text, [])[0]) == mids


def test_a_label_of_the_sentence_before_gives_no_context():
    created, counts = find_attack_refs("We used MITRE ATT&CK. The file S0002 was dropped.", [])
    assert created == [] and counts["no_context"] == 1


def test_a_name_right_after_the_id_is_read():
    created, counts = find_attack_refs("ATT&CK group G0007 (APT29) was seen.", [])
    assert created == [] and counts["name_mismatch"] == 1
    assert _mids(find_attack_refs("ATT&CK group G0007 (APT28) was seen.", [])[0]) == ["G0007"]


def test_a_known_entity_without_mentions_keeps_those_of_its_name():
    text = "APT28 came back. ATT&CK group G0007."
    known = RawEntity(value="APT28", entity_type=EntityType.THREAT_ACTOR, mitre_id="G0007", source="gazetteer")
    find_attack_refs(text, [known])
    assert _spans(known, text) == ["APT28", "G0007"]


@pytest.mark.parametrize("unit", [
    "ATT&CK ID (ID: G0007 [", "ATT&CK group G0007 (", "https://attack.mitre.org/groups/G0007 ",
])
def test_a_line_of_repeated_contexts_takes_a_time_in_proportion(unit):
    def seconds(count: int) -> float:
        started = time.perf_counter()
        find_attack_refs(unit * count, [])
        return time.perf_counter() - started
    seconds(100)
    assert seconds(8000) < 20 * max(seconds(1000), 0.02)


def test_one_long_line_of_ids_is_not_copied_into_each_entity():
    mids = sorted(mid for mid in aliases._load()[1] if re.fullmatch(r"[GS][0-9]{4}", mid))
    text = "| ATT&CK ID " * (len(mids) + 1) + "|\n|" + "|".join(mids) + "|" + "x" * 100_000
    created, _ = find_attack_refs(text, [])
    assert len(created) > 1000
    assert sum(len(e.model_dump_json()) for e in created) < 2_000_000


def test_a_name_of_the_other_family_is_no_clash():
    # APT29 is only a group (G0016): it is no clash with the software id S0002.
    created, counts = _refs("| ATT&CK ID | Name |\n| --- | --- |\n| S0002 | APT29 |\n")
    assert _mids(created) == ["S0002"] and counts["name_mismatch"] == 0


def test_a_name_of_another_software_of_the_family_is_a_clash():
    created, counts = _refs("| ATT&CK ID | Name |\n| --- | --- |\n| S0002 | Cobalt Strike |\n")
    assert created == [] and counts["name_mismatch"] == 1


def test_the_name_of_the_same_entry_is_no_clash():
    created, counts = _refs("ATT&CK group APT28 (G0007) was seen.")
    assert _mids(created) == ["G0007"] and counts["name_mismatch"] == 0


# ── Merge with what the gazetteer already holds (step 5) ─────────────────────────────────

def test_a_known_entity_with_the_same_id_takes_the_spans_without_a_duplicate():
    text = "Fancy Bear was seen. ATT&CK group G0007 and later ATT&CK group G0007 again."
    known = [RawEntity(value="APT28", entity_type=EntityType.THREAT_ACTOR, mitre_id="G0007",
                       source="gazetteer", mentions=[Mention(start=0, end=10, sentence="Fancy Bear")])]
    created, counts = _refs(text, known)
    assert created == []
    assert counts["merged"] == 2
    starts = [m.start for m in known[0].mentions]
    assert starts == sorted(set(starts))
    assert _spans(known[0], text) == ["Fancy Bear", "G0007", "G0007"]


def test_a_repeated_id_is_one_entity_with_every_span():
    text = "ATT&CK group G0007 first. ATT&CK group G0007 again."
    created, counts = _refs(text)
    assert _mids(created) == ["G0007"]
    assert counts["merged"] == 1
    assert _spans(created[0], text) == ["G0007", "G0007"]


def test_the_mentions_are_capped_and_the_cap_is_not_silent():
    text = TABLE_HEADER_ONLY + "".join("| G0007 |\n" for _ in range(MENTION_CAP + 10))
    created, counts = _refs(text)
    assert len(created) == 1 and len(created[0].mentions) == MENTION_CAP
    starts = [m.start for m in created[0].mentions]
    assert starts == sorted(starts)
    assert counts["merged"] == MENTION_CAP + 9



# ── Deny rows (the analyst's decision) ───────────────────────────────────────────────────

def test_a_denied_name_is_not_created(monkeypatch):
    monkeypatch.setattr(overrides, "denied_keys", lambda: frozenset({(overrides.normalise("APT28"), "threat_actor")}))
    created, _ = _refs("ATT&CK group G0007 was seen.")
    assert created == []


# ── Linear time: a megabyte of ids, of pipes, of table rows ──────────────────────────────

@pytest.mark.parametrize("text", [
    "G0007 " * 170_000,
    "|" * 500_000 + " ATT&CK ID G0007",
    TABLE_HEADER_ONLY + "| G0007 |\n" * 80_000,
])
def test_a_megabyte_is_read_in_about_a_second(text):
    started = time.perf_counter()
    _refs(text)
    assert time.perf_counter() - started < 5.0


# ── The applicable fixtures of the offline harness, on the real module ───────────────────

FIXTURES = {case.case_id: case for case in build_synthetic_attack_id_fixtures()}


def _run_fixture(case_id: str):
    text = FIXTURES[case_id].source_text
    known, _ = match_gazetteer_traced(text)
    return _refs(text, known)


def test_fixture_01_table_column_resolves_both_ids():
    created, _ = _run_fixture("id-01-table-header-bare")
    assert _mids(created) == ["G0007", "S0002"]


def test_fixture_02_id_merges_with_the_alias_mention():
    created, counts = _run_fixture("id-02-id-name-merge")
    assert created == [] and counts["merged"] == 1


def test_fixture_03_paired_name_of_another_group_is_a_clash():
    created, counts = _run_fixture("id-03-name-id-contradiction")
    assert created == [] and counts["name_mismatch"] == 1


def test_fixture_04_official_urls_resolve():
    created, _ = _run_fixture("id-04-official-attack-url")
    assert _mids(created) == ["G0016", "S0154"]


def test_fixture_05_spoofed_urls_are_refused():
    created, counts = _run_fixture("id-05-spoofed-url-rejected")
    assert created == [] and counts["no_context"] == 2


def test_fixture_06_hardware_codes_without_context_are_ignored():
    created, counts = _run_fixture("id-06-hardware-code-no-context")
    assert created == [] and counts["no_context"] == 2


def test_fixture_07_ids_inside_tokens_are_not_candidates():
    created, counts = _run_fixture("id-07-embedded-in-token")
    assert created == [] and counts["found"] == 0 and counts["no_context"] == 0


def test_fixture_08_absent_id_is_unknown():
    created, counts = _run_fixture("id-08-unknown-id")
    assert created == [] and counts["unknown_id"] == 1


def test_fixture_12_recognised_group_is_merged_and_the_unknown_one_is_not_resolved():
    created, counts = _run_fixture("id-12-unknown-group-threat-actor")
    assert created == [] and counts["merged"] == 1


def test_fixture_13_unavailable_index(monkeypatch):
    monkeypatch.setattr(stage2b_gazetteer, "load_error", lambda: "gazetteer.json not found")
    created, counts = _run_fixture("id-13-index-unavailable")
    assert created == [] and counts["index_unavailable"] == 1
    # The fixture expects S0002 too: here the label "MITRE ATT&CK" is followed by G0007, another
    # code, so S0002 has no context of its own (the rule of _label_before).
    assert counts["no_context"] == 1


# ── The run: the stage report, the bundle, no relationship ───────────────────────────────

@pytest.fixture()
def offline_run(monkeypatch, mock_llm):
    for module in ("pipeline.stage2c_ttp_semantic", "pipeline.stage2d_cyner", "pipeline.stage2e_gliner"):
        monkeypatch.setattr(f"{module}._SKIP_HEAVY", True)
    mock_llm.return_value = json.dumps({
        "threat_actors": [], "malware_families": [], "tools": [], "ttps": [],
        "relationships": [], "ioc_associations": [],
    })
    overrides.reload()
    yield
    overrides.reload()


def _options() -> RunOptions:
    return RunOptions(consensus=False, document_relations=False, llm_parallelism=1,
                      disabled=frozenset({"2f"}), verify_relationships=False, verify_ttps=False)


def test_a_run_names_the_bare_ids_in_the_entities_and_the_bundle(offline_run):
    result = run_document(Document(text=TABLE, original_filename="r.txt"), _options())

    assert result.outcome("2b").details["attack_refs"]["found"] == 2
    apt = next(e for e in result.entities if e.mitre_id == "G0007")
    assert apt.value == "APT28" and any("G0007" in m.sentence for m in apt.mentions)
    assert _spans(apt, TABLE) == ["G0007"]

    objects = json.loads(result.bundle.serialize())["objects"]
    group = next(o for o in objects if o.get("name") == "APT28")
    assert group["type"] == "intrusion-set"          # ADR-0142: a recognised group with a G id
    # Stage 4 writes no mitre-attack reference on a group or a tool (only on TTPs): the report's
    # sentence that names the id is what the bundle carries of the citation.
    assert any("G0007" in str(m) for m in group["x_ctiparsor_mentions"])
    assert not [o for o in objects if o["type"] == "relationship"]


def test_a_run_without_attack_ids_has_no_attack_refs_in_the_stage_report(offline_run):
    result = run_document(Document(text="A report about nothing in particular.", original_filename="r.txt"),
                          _options())
    assert "attack_refs" not in (result.outcome("2b").details or {})


@pytest.fixture()
def job_row(temp_db):
    """A job row of the store, as the worker inserts it before a run."""
    job_id = "j1395"
    ts = temp_db.now_iso()
    with temp_db.get_conn() as conn:
        conn.execute("INSERT INTO jobs (id, original_filename, status, pipeline_mode, report_text, created_at, "
                     "updated_at) VALUES (?,?,?,?,?,?,?)",
                     (job_id, "r.txt", "reviewing", "full", TABLE, ts, ts))
        conn.commit()
    return job_id


def _stored_spans(temp_db, job_id: str) -> list[tuple]:
    from pipeline.object_mentions import mentions_from_json
    with temp_db.get_conn() as conn:
        row = conn.execute("SELECT mentions_json FROM entities WHERE job_id=? AND value=?",
                           (job_id, "APT28")).fetchone()
    return [(m.start, m.end) for m in mentions_from_json(row["mentions_json"])]


def test_the_mentions_survive_a_quick_finalize(offline_run, temp_db, job_row):
    from api import worker

    run_document(Document(text=TABLE, original_filename="r.txt"), _options(),
                 hooks=worker._WorkerHooks(job_row, None, time.monotonic()))
    before = _stored_spans(temp_db, job_row)
    assert before and TABLE[before[0][0]:before[0][1]] == "G0007"

    json.loads(worker.re_run_final_stages(job_row, quick=True))
    assert _stored_spans(temp_db, job_row) == before
