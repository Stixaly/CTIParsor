"""Issues #935 + #981 — exact ATT&CK id vs parent level, and what Stage 3f hides.

#935: the F1 gap between the parent level and the exact id is diagnosed by
`python -m evaluation.ttp_exact_errors` (docs/eval/ttp-exact-id-935-981.md).
The correction measured here: the parent fallback — when the model selects a
sub-technique but not its parent, although the parent was among the offered
candidates, the excerpt did not distinguish the sub (the prompt's own rule),
so the selection falls back to the parent (TTP_PARENT_FALLBACK=1).  The parent
level is unchanged by construction (the parent was already counted through its
sub); the exact id stops carrying a sub the text does not support.  The flag is
OFF by default: the correction is measured and published, the flip of the
default is a separate decision (governance, bugrev-935).

#981: three presentation limits of the selection prompt.
  * the definitions a load failure leaves unread must be visible on the
    Selection itself, not only in a log (`definitions_missing`);
  * candidates the prompt budget drops are traced, one review entry each,
    not only a counter;
  * the definition/hint clip lengths are settings (TTP_DEFINITION_CHARS,
    TTP_HINT_CHARS), so a variant is measurable without a code edit.

Every LLM call is a fake; no API key or model is needed.
"""
from __future__ import annotations

import json
import os
import sys

import pytest

from pipeline import llm_stats, mitre_db
from pipeline import stage3f_ttp_select as sel
from pipeline.ttp_retrieval import TtpCandidate

TEXT = ("The actor sent emails with malicious Word attachments to finance staff. "
        "Once opened, the macro ran PowerShell to download a second-stage loader.\n"
        "Credentials were later dumped from LSASS memory with a custom tool.")


@pytest.fixture(autouse=True)
def _fresh_definitions_and_stats():
    sel._forget_definitions()
    llm_stats.reset_last_call()
    before = llm_stats.snapshot()
    yield before
    sel._forget_definitions()
    llm_stats.reset_last_call()


def _cands(*ids):
    return [TtpCandidate(attack_id=i, name=f"name {i}", sources=["dense"], passage="p") for i in ids]


def _answer(*items):
    return lambda system, user: json.dumps({"selected": list(items)})


# ── #981: a definitions load failure is visible on the Selection ─────────────

def test_a_definitions_load_failure_is_marked_on_the_selection_981(monkeypatch):
    def unreadable():
        raise RuntimeError("index cut in half")

    monkeypatch.setattr(mitre_db, "get_techniques", unreadable)
    out = sel.select_ttps(TEXT, _cands("T1566.001"), _answer(
        {"attack_id": "T1566.001", "evidence_quote": "sent emails with malicious Word attachments"}))
    assert out.status == sel.OK
    assert out.definitions_missing is True               # red before the fix
    assert sel.definitions_error() is not None
    assert "T1566.001" in {t.mitre_id for t in out.selected}


def test_a_successful_load_clears_the_marker_981(monkeypatch, _fresh_definitions_and_stats):
    def unreadable():
        raise RuntimeError("index cut in half")

    monkeypatch.setattr(mitre_db, "get_techniques", unreadable)
    out = sel.select_ttps(TEXT, _cands("T1566.001"), _answer())
    assert out.definitions_missing is True
    monkeypatch.undo()
    out = sel.select_ttps(TEXT, _cands("T1566.001"), _answer())
    assert out.definitions_missing is False
    assert sel.definitions_error() is None


def test_the_missing_definitions_counter_is_bumped_per_call_981(monkeypatch, _fresh_definitions_and_stats):
    before = _fresh_definitions_and_stats
    def unreadable():
        raise RuntimeError("index cut in half")

    monkeypatch.setattr(mitre_db, "get_techniques", unreadable)
    sel.select_ttps(TEXT, _cands("T1566.001"), _answer())
    sel.select_ttps(TEXT, _cands("T1059"), _answer())
    after = llm_stats.snapshot()
    assert after.get("ttp_selection_definitions_missing", 0) - before.get("ttp_selection_definitions_missing", 0) == 2


# ── #981: candidates dropped by the prompt budget leave a trace ──────────────

def test_candidates_dropped_by_the_budget_are_traced_in_review_981():
    from pipeline.llm_parse import fit_report

    report = "abc " * 2000
    cands = [TtpCandidate(attack_id=f"T10{i:02d}", name=f"Technique {i}", passage="x" * 200, sources=["dense"])
             for i in range(8)]
    # Room for seven candidates, markers included: the eighth is not offered.
    limit = len(fit_report(sel._SELECT_USER_TEMPLATE, report, None,
                           candidates=sel.format_candidates(cands[:7]))[0])
    before = llm_stats.snapshot()
    out = sel.select_ttps(report, cands, _answer(), max_prompt_chars=limit)
    assert out.status == sel.OK
    dropped = [r for r in out.review if r.attack_id == "T1007"]
    assert len(dropped) == 1                                   # red before the fix
    assert "budget" in dropped[0].reason or "not offered" in dropped[0].reason
    after = llm_stats.snapshot()
    assert after["ttp_selection_candidates_not_offered"] - before.get("ttp_selection_candidates_not_offered", 0) == 1


def test_a_failed_call_reviews_the_dropped_candidates_too_981():
    from pipeline.llm_parse import fit_report

    report = "abc " * 2000
    cands = [TtpCandidate(attack_id=f"T10{i:02d}", name=f"Technique {i}", passage="x" * 200, sources=["dense"])
             for i in range(8)]
    limit = len(fit_report(sel._SELECT_USER_TEMPLATE, report, None,
                           candidates=sel.format_candidates(cands[:7]))[0])
    out = sel.select_ttps(report, cands, lambda s, u: "", max_prompt_chars=limit)
    assert out.status == sel.FAILED
    assert {r.attack_id for r in out.review} >= {"T1000", "T1007"}   # offered and dropped alike


# ── #981: the clip lengths are settings ──────────────────────────────────────

def test_the_definition_clip_length_is_a_setting_981(monkeypatch):
    cands = _cands("T1566.001")
    monkeypatch.setenv("TTP_DEFINITION_CHARS", "40")
    line = [ln for ln in sel.format_candidates(cands).splitlines() if "T1566.001" in ln][0]
    assert len(line) <= 40 + 40          # id + name prefix plus at most 40 chars of definition
    monkeypatch.setenv("TTP_DEFINITION_CHARS", "0")     # 0: the full definition
    line0 = [ln for ln in sel.format_candidates(cands).splitlines() if "T1566.001" in ln][0]
    from pipeline import stage3f_ttp_select as s3f
    full = s3f._definitions().get("T1566.001", "")
    assert full and full[:100] in line0


# ── #935: the parent fallback ────────────────────────────────────────────────

QUOTE = "sent emails with malicious Word attachments"


def test_parent_fallback_demotes_a_lone_sub_to_its_offered_parent_935(monkeypatch):
    monkeypatch.setenv("TTP_PARENT_FALLBACK", "1")
    before = llm_stats.snapshot()
    out = sel.select_ttps(TEXT, _cands("T1059", "T1059.001"), _answer(
        {"attack_id": "T1059.001", "evidence_quote": QUOTE, "reason": "PowerShell"}))
    assert out.status == sel.OK
    assert [t.mitre_id for t in out.selected] == ["T1059"]      # red before the fix
    assert out.selected[0].evidence_text == QUOTE
    after = llm_stats.snapshot()
    assert after.get("ttp_selection_parent_fallback", 0) - before.get("ttp_selection_parent_fallback", 0) == 1


def test_parent_fallback_keeps_the_sub_when_the_parent_was_not_offered_935(monkeypatch):
    monkeypatch.setenv("TTP_PARENT_FALLBACK", "1")
    out = sel.select_ttps(TEXT, _cands("T1059.001"), _answer(
        {"attack_id": "T1059.001", "evidence_quote": QUOTE}))
    assert [t.mitre_id for t in out.selected] == ["T1059.001"]


def test_parent_fallback_keeps_a_sub_the_model_distinguished_from_its_parent_935(monkeypatch):
    # Both selected: the model said the excerpt distinguishes the sub — keep both.
    monkeypatch.setenv("TTP_PARENT_FALLBACK", "1")
    out = sel.select_ttps(TEXT, _cands("T1059", "T1059.001"), _answer(
        {"attack_id": "T1059", "evidence_quote": "ran PowerShell to download a second-stage loader"},
        {"attack_id": "T1059.001", "evidence_quote": QUOTE}))
    assert {t.mitre_id for t in out.selected} == {"T1059", "T1059.001"}


def test_parent_fallback_is_off_by_default_935():
    # Governance (bugrev-935): no default is adopted on the ticket's say-so
    # alone — the correction is measured and published, the flip of the
    # default is a separate decision.  Off by default; the measured gain
    # (exact F1 +0.144, paired 95% CI [+0.078, +0.214] on AnnoCTR dev,
    # docs/eval/ttp-exact-id-935-981.md) is what would justify flipping it.
    out = sel.select_ttps(TEXT, _cands("T1059", "T1059.001"), _answer(
        {"attack_id": "T1059.001", "evidence_quote": QUOTE}))
    assert [t.mitre_id for t in out.selected] == ["T1059.001"]     # red while the default is 1


def test_parent_fallback_can_be_turned_off_935(monkeypatch):
    monkeypatch.setenv("TTP_PARENT_FALLBACK", "0")
    out = sel.select_ttps(TEXT, _cands("T1059", "T1059.001"), _answer(
        {"attack_id": "T1059.001", "evidence_quote": QUOTE}))
    assert [t.mitre_id for t in out.selected] == ["T1059.001"]


def test_parent_fallback_dedups_two_subs_of_the_same_parent_935(monkeypatch):
    monkeypatch.setenv("TTP_PARENT_FALLBACK", "1")
    out = sel.select_ttps(TEXT, _cands("T1071", "T1071.001", "T1071.002"), _answer(
        {"attack_id": "T1071.001", "evidence_quote": QUOTE},
        {"attack_id": "T1071.002", "evidence_quote": "ran PowerShell to download a second-stage loader"}))
    assert [t.mitre_id for t in out.selected] == ["T1071"]


# ── eval tool: a run name is a folder name, never a path ─────────────────────

def test_a_run_name_cannot_escape_the_runs_directory(tmp_path):
    from evaluation import ttp_exact_errors as tee

    outside = tmp_path / "evil-run"          # outside OUT/runs on purpose
    (outside / "docs").mkdir(parents=True)
    (outside / "run.json").write_text("{}", encoding="utf-8")
    (outside / "docs" / "d1.json").write_text('{"ttp_ids": ["T1059"]}', encoding="utf-8")
    rel = os.path.relpath(outside, tee.OUT / "runs")     # contains ".."
    with pytest.raises(SystemExit):                        # red before the fix: reads it
        tee._load_run(rel)
    for bad in ("", ".", "..", "a/b", "a\\b", "../x", "a/../../pwned", "x y"):
        with pytest.raises(SystemExit):
            tee._load_run(bad)
    d = tee._run_dir("sel-dev-dcd685e")
    assert d == (tee.OUT / "runs" / "sel-dev-dcd685e").resolve()
    assert d.is_relative_to((tee.OUT / "runs").resolve())


def test_the_cli_rejects_a_traversal_run_name_before_any_read_or_write(monkeypatch):
    from evaluation import ttp_exact_errors as tee

    monkeypatch.setattr(sys, "argv", ["ttp_exact_errors", "--run", "a/../../pwned"])
    with pytest.raises(SystemExit):                        # red before the fix
        tee.main()
    assert not (tee.OUT / "ttp-exact-errors-a").exists()   # no directory made
    assert not (tee.OUT.parent / "pwned.json").exists()  # no file written outside OUT

    monkeypatch.setattr(sys, "argv",
                        ["ttp_exact_errors", "--compare", "../w0", "a/../../w1", "--split", "dev"])
    before = set(tee.OUT.glob("ttp-exact-compare-*"))
    with pytest.raises(SystemExit):
        tee.main()
    assert set(tee.OUT.glob("ttp-exact-compare-*")) == before   # nothing written


def test_parent_fallback_leaves_no_id_in_both_selected_and_review_935(monkeypatch):
    # A cut answer: the model's one complete choice is the sub; the offered
    # parent got no choice before the cut, so it lands in review.  The fallback
    # then promotes the sub to that parent — which must not stay in review too.
    monkeypatch.setenv("TTP_PARENT_FALLBACK", "1")
    item = {"attack_id": "T1059.001", "evidence_quote": QUOTE, "reason": "powershell"}
    raw = '{"selected": [' + json.dumps(item)          # the list is left open: a cut answer
    out = sel.select_ttps(TEXT, _cands("T1059", "T1059.001"), lambda s, u: raw)
    assert out.status == sel.TRUNCATED
    sel_ids = {t.mitre_id.upper() for t in out.selected}
    rev_ids = {r.attack_id.upper() for r in out.review}
    assert sel_ids == {"T1059"}                            # the sub fell back to its offered parent
    assert not (sel_ids & rev_ids)                        # red before the fix: T1059 is in both


def test_indiscernable_pairs_denominator_counts_every_wrong_sub_prediction(monkeypatch, tmp_path):
    from evaluation import annoctr, attack
    from evaluation import ttp_exact_errors as tee

    # One gold doc annotated T1059.001; the run predicted its sibling T1059.002,
    # whose first 180 definition characters are identical.
    doc = annoctr.AnnoctrDoc(doc_id="d1", split="dev", vendor="v", date="2026-01-01", text="x",
                             layers=frozenset({"general", "cyber"}),
                             techniques=[annoctr.Mention(label="T1059.001", surface="s",
                                                        kind="explicit")])
    monkeypatch.setattr(tee.annoctr, "load", lambda *a, **k: [doc])
    out = tmp_path / "eval"
    run_dir = out / "runs" / "r1"
    (run_dir / "docs").mkdir(parents=True)
    (run_dir / "run.json").write_text(
        json.dumps({"manifest": {"attack": {"release": attack.default_release()}}}), encoding="utf-8")
    (run_dir / "docs" / "d1.json").write_text(json.dumps({
        "ttp_ids": ["T1059.002"], "ttp_candidates": ["T1059.001", "T1059.002"], "ttp_review": []}),
        encoding="utf-8")
    monkeypatch.setattr(tee, "OUT", out)
    same = "identical definition " * 20
    monkeypatch.setattr(mitre_db, "get_techniques",
                        lambda: [{"id": "T1059.001", "description": same},
                                 {"id": "T1059.002", "description": same}])
    # No ATT&CK data in a clean checkout (data/ is not tracked): stub the
    # catalogue so the test does not depend on data/enterprise-attack.json.
    class _StubCat:
        def summary(self):
            return {}
    monkeypatch.setattr(tee, "_canon_fn",
                        lambda release, run_release: (lambda tid: (tid or "").upper(), _StubCat()))
    report = tee.classify_run("r1", "dev")
    ind = report["indiscernable_180"]
    # The (gold sub, predicted sibling sub) pair is counted twice — once as a missed
    # gold (pred_sibling_sub), once as an exact-level FP (fp_wrong_sibling_sub) — and
    # both are wrong-sub predictions the denominator must count.
    assert ind["n_pairs"] == 2
    assert ind["n_wrong_sub_pairs"] == 2                # red before the fix: 1


# ── Governance (bugrev-935): the three flags are recorded, overridable, contracted,
#    and part of the Stage 3 checkpoint fingerprint ──────────────────────────

FLAGS_935 = ("TTP_PARENT_FALLBACK", "TTP_DEFINITION_CHARS", "TTP_HINT_CHARS")


def test_the_three_flags_are_captured_with_their_effective_value_935(monkeypatch):
    from api import run_config
    for name in FLAGS_935:
        monkeypatch.delenv(name, raising=False)
    absent = run_config.captured_env()
    for name in FLAGS_935:
        assert name in absent                       # red before the fix: not captured
    assert absent["TTP_PARENT_FALLBACK"] == "false"     # off by default
    assert absent["TTP_DEFINITION_CHARS"] == "180"
    assert absent["TTP_HINT_CHARS"] == "160"
    monkeypatch.setenv("TTP_PARENT_FALLBACK", "1")
    monkeypatch.setenv("TTP_DEFINITION_CHARS", "400")
    monkeypatch.setenv("TTP_HINT_CHARS", "0")
    present = run_config.captured_env()
    assert present["TTP_PARENT_FALLBACK"] == "true"
    assert present["TTP_DEFINITION_CHARS"] == "400"
    # 0 is not "full passage" (secrev-935): the recorded value is the effective,
    # ceiled one, so the record says what the prompt actually did.
    assert present["TTP_HINT_CHARS"] == str(sel._MAX_HINT_CHARS)
    # flag absent vs present: captured_env() differs
    assert {k: absent[k] for k in FLAGS_935} != {k: present[k] for k in FLAGS_935}


def test_the_three_flags_are_rerun_overridable_and_in_the_contract_935():
    import json
    from pathlib import Path

    from api.run_config_overrides import RERUN_OVERRIDABLE_ENV, validate_run_config_overrides
    for name in FLAGS_935:
        assert name in RERUN_OVERRIDABLE_ENV        # red before the fix
    overrides = validate_run_config_overrides(
        {"TTP_PARENT_FALLBACK": True, "TTP_DEFINITION_CHARS": 400, "TTP_HINT_CHARS": "0"})
    assert overrides == {"TTP_PARENT_FALLBACK": "1", "TTP_DEFINITION_CHARS": "400",
                         "TTP_HINT_CHARS": "0"}         # red before the contract is regenerated
    entries = json.loads((Path(__file__).resolve().parent.parent / "contract" / "config.json")
                         .read_text(encoding="utf-8"))["entries"]
    for name in FLAGS_935:
        assert f"env {name}" in entries             # red before the contract is regenerated


def test_the_three_flags_change_the_stage3_checkpoint_fingerprint_935(monkeypatch):
    from pipeline import stage3_llm
    from pipeline.orchestrator import stage3_fingerprint

    def fingerprint() -> str:
        settings = stage3_llm.stage3_settings(consensus=False, verify_rels=False,
                                             verify_ttps=True, ttp_mode="select")
        return stage3_fingerprint(settings, {})

    for name in FLAGS_935:
        monkeypatch.delenv(name, raising=False)
    base = fingerprint()
    s0 = stage3_llm.stage3_settings(consensus=False, verify_rels=False, verify_ttps=True,
                                   ttp_mode="select")["ttp_select"]
    assert s0["parent_fallback"] is False            # red before the fix: key absent
    assert s0["definition_chars"] == 180
    assert s0["hint_chars"] == 160
    # each flag alone, absent vs present, changes the sha256 of the settings
    for name, value in (("TTP_PARENT_FALLBACK", "1"), ("TTP_DEFINITION_CHARS", "400"),
                       ("TTP_HINT_CHARS", "0")):
        monkeypatch.delenv(name, raising=False)
        before = fingerprint()
        monkeypatch.setenv(name, value)
        after = fingerprint()
        assert after != before, name                # red before the fix: identical hash
        monkeypatch.delenv(name, raising=False)
    assert fingerprint() == base


# ── Security review (secrev-935): the clip lengths are ceiled, and a run file
#    is read bounded ─────────────────────────────────────────────────────────

def test_the_hint_clip_is_ceiled_even_when_the_flag_is_huge_935(monkeypatch):
    # A rerun accepts values up to 256 chars, so TTP_HINT_CHARS=9…9 is a ~1e255
    # int: without a ceiling the quoted passage (report text OUTSIDE the
    # spotlight markers, {candidates} is a separate template field) is copied
    # whole into the prompt, per candidate.
    monkeypatch.setenv("TTP_HINT_CHARS", "9" * 256)
    assert 1 <= sel.hint_chars() <= sel._MAX_HINT_CHARS      # red before the fix: ~1e255
    monkeypatch.setenv("TTP_HINT_CHARS", "0")                  # "full" is not allowed for a passage
    assert sel.hint_chars() == sel._MAX_HINT_CHARS           # red before the fix: 0
    c = TtpCandidate(attack_id="T1059", name="n", sources=["dense"], passage="A" * 100000)
    line = [ln for ln in sel.format_candidates([c]).splitlines() if "retrieved for" in ln][0]
    assert len(line) <= sel._MAX_HINT_CHARS + 40              # red before the fix: ~100000


def test_the_definition_clip_is_ceiled_but_zero_stays_full_935(monkeypatch):
    monkeypatch.setenv("TTP_DEFINITION_CHARS", "100000")
    assert sel.definition_chars() == sel._MAX_DEFINITION_CHARS
    monkeypatch.setenv("TTP_DEFINITION_CHARS", "9" * 256)      # out of its range: the default (#1246)
    assert sel.definition_chars() == 180                       # red before the fix: ~1e255
    monkeypatch.setenv("TTP_DEFINITION_CHARS", "-1")
    assert sel.definition_chars() == 0
    monkeypatch.setenv("TTP_DEFINITION_CHARS", "0")
    assert sel.definition_chars() == 0                         # 0 = full definition (index-bounded)


def test_a_run_file_is_read_bounded_secrev(tmp_path, monkeypatch):
    # Same contract as evaluation.__main__'s MAX_SCORE_BYTES: stat first, then at
    # most cap+1 bytes — never json.loads an unbounded read of a run file.
    from evaluation import ttp_exact_errors as tee

    out = tmp_path / "eval"
    run_dir = out / "runs" / "r1"
    (run_dir / "docs").mkdir(parents=True)
    (run_dir / "run.json").write_text("{}", encoding="utf-8")
    (run_dir / "docs" / "big.json").write_text('{"ttp_ids": ["T1059"]}', encoding="utf-8")
    monkeypatch.setattr(tee, "OUT", out)
    monkeypatch.setattr(tee, "MAX_RUN_FILE_BYTES", 16, raising=False)
    with pytest.raises(SystemExit):                 # red before the fix: read whole, no exit
        tee._load_run("r1")
    (run_dir / "run.json").write_text('{"manifest": "x" * 64}', encoding="utf-8")
    with pytest.raises(SystemExit):                 # the run.json itself is bounded too
        tee._load_run("r1")
