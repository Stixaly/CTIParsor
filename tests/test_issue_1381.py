"""#1381: each Stage 3 passage is recorded with its exact position and what the model did with it.

The model is a fake `enrich_chunk`: no provider is reached."""
import json
import random
import re

import pytest

from api import worker
from pipeline import llm_stats, passages, stage3_llm
from pipeline import ttp_retrieval as tr
from pipeline.orchestrator import Document, FileCheckpoint, Hooks, RunOptions, run_document
from pipeline.passages import passage_spans
from pipeline.stage1_ingestion import chunk_text
from pipeline.stage3_llm import LLMEnrichmentResult
from pipeline.ttp_retrieval import TtpCandidate

# ── Positions ────────────────────────────────────────────────────────────────


def _solid(text: str) -> str:
    return "".join(text.split())


def _check_spans(text: str, max_chars: int, overlap: int) -> None:
    chunks = chunk_text(text, max_chars=max_chars, overlap=overlap)
    spans = passage_spans(text, chunks, max_chars, overlap)
    assert len(spans) == len(chunks)
    for chunk, (start, end) in zip(chunks, spans, strict=True):
        if not _solid(chunk):
            assert (start, end) == (None, None)
            continue
        assert 0 <= start < end <= len(text)
        assert not text[start].isspace() and not text[end - 1].isspace()
        assert _solid(text[start:end]) == _solid(chunk)


PARA = "The loader é contacts the server, then waits. 🐍𝒜 Группа атакует сеть. "


@pytest.mark.parametrize("text", [
    "\n\n".join(f"Étape {i}. {PARA * 3}" for i in range(12)),
    "\r\n\r\n".join(f"Part {i}.\r\n{PARA * 2}" for i in range(12)),
    "\n\n\n\n\n".join(f"  \t{PARA * 2}  " for i in range(10)),
    "\n\n".join([PARA * 3] * 15),                                     # the same paragraph again and again
    "Short.\n\n" + "word " * 400 + "\n\nend\n\n" + PARA * 20,         # units longer than max_chars
    "abcdefgh" * 500,                                                 # no line break, no space
    PARA * 40,                                                        # no line break
    "\n".join(f"{PARA}{i % 3}" for i in range(4)),                    # three single line breaks
    "x" + " " * 900 + "y" * 100,                                      # a slice of blanks only
    "",
])
@pytest.mark.parametrize("max_chars,overlap", [(300, 100), (3000, 400), (200, 0)])
def test_each_span_holds_exactly_its_passage(text, max_chars, overlap):
    _check_spans(text, max_chars, overlap)


def test_spans_of_random_texts():
    rng = random.Random(1381)
    atoms = ["a", "é", "𝒜", "Ж", " ", " ", " ", "\n", "\n\n", "\r\n", "\t", "\u00a0", "word", "same line"]
    for _ in range(300):
        text = "".join(rng.choice(atoms) for _ in range(rng.randrange(0, 600)))
        max_chars = rng.randrange(20, 200)
        _check_spans(text, max_chars, rng.randrange(0, max_chars))


def test_no_position_is_guessed(monkeypatch):
    text = "\n\n".join(f"{i} {PARA * 3}" for i in range(6))
    chunks = chunk_text(text, max_chars=300)
    unknown = [(None, None)] * len(chunks)
    assert passage_spans(text, [*chunks[:-1], "other"], 300) == unknown      # not what these settings cut
    assert passage_spans(text, chunks, 500) == unknown
    offsets = passages.chunk_offsets
    monkeypatch.setattr(passages, "chunk_offsets", lambda *a: [o[1:] + o[:1] for o in offsets(*a)])
    assert passage_spans(text, chunks, 300) == unknown                        # a character differs
    monkeypatch.setattr(passages, "chunk_offsets", lambda *a: 1 / 0)
    said = []
    monkeypatch.setattr(passages.logger, "warning", lambda *a: said.append(a))
    assert passage_spans(text, chunks, 300) == unknown
    assert [a[1:] for a in said] == [("ZeroDivisionError",)]


# ── The record of a run ──────────────────────────────────────────────────────


class Killed(BaseException):
    pass


@pytest.fixture()
def model(monkeypatch):
    """A fake model that answers each passage according to the MARK word it starts with."""
    for module in ("pipeline.stage2c_ttp_semantic", "pipeline.stage2d_cyner", "pipeline.stage2e_gliner"):
        monkeypatch.setattr(f"{module}._SKIP_HEAVY", True)
    monkeypatch.setenv("LLM_PROVIDER", "vllm")
    monkeypatch.setattr(stage3_llm, "_PROVIDER", "vllm")
    monkeypatch.setattr(stage3_llm, "_call_llm", lambda *a, **k: pytest.fail("a provider was called"))
    state = {"answered": True, "die_on": None, "selections": 0}

    def enrich(chunk, ents, **kwargs):
        mark = re.findall(r"MARK-(\w+)", chunk)[-1]          # the first may be in the overlap
        state["answered"] = mark not in ("garbled", "down")
        if mark == "down":
            llm_stats.record_call("connection refused")
            llm_stats.bump("extraction_provider_failed")
        if mark == "crash":
            raise RuntimeError("secret report text in the message")
        return LLMEnrichmentResult(threat_actors=["APT29"]) if mark == "found" else LLMEnrichmentResult()

    def select(chunk, retrieved, *args, **kwargs):
        state["selections"] += 1
        if state["selections"] == state["die_on"]:
            raise Killed
        return LLMEnrichmentResult()

    monkeypatch.setattr(stage3_llm, "enrich_chunk", enrich)
    monkeypatch.setattr(stage3_llm, "select_chunk_ttps", select)
    monkeypatch.setattr(stage3_llm, "last_chunk_answered", lambda: state["answered"])
    return state


def _opts(**kw) -> RunOptions:
    kw = {"disabled": frozenset({"2f"}), "verify_relationships": False, "verify_ttps": False, **kw}
    return RunOptions(consensus=False, document_relations=False, verify_types=False, llm_parallelism=1,
                      checkpoint_every=1, **kw)


def _para(mark: str, ioc: bool = True) -> str:
    head = f"MARK-{mark}. " + ("Traffic went to 185.220.101.45 that day. " if ioc else "")
    return head + "the meeting went on and on without anything to say. " * 56


def _report(*marks: str) -> str:
    """A short cover, one passage per mark, and a passage with neither an IoC nor a name."""
    return "\n\n".join(["MARK-cover " + "-" * 170, *(_para(m) for m in marks), _para("quiet", ioc=False)])


def _record(result) -> dict:
    return result.outcome("3").details["passages"]


def _states(result) -> list[tuple]:
    return [(i["state"], i.get("reason")) for i in _record(result)["items"]]


def test_every_state_and_reason(model):
    text = _report("found", "empty", "garbled", "crash", "down")
    result = run_document(Document(text=text), _opts())

    assert _states(result) == [
        ("not_sent", "short"), ("read", None), ("read_empty", None), ("failed", "no_usable_answer"),
        ("failed", "exception"), ("failed", "provider_failed"), ("not_sent", "no_signal")]
    record = _record(result)
    assert record["version"] == 1 and len(record["text_sha256"]) == 64
    for number, (item, chunk) in enumerate(zip(record["items"], result.chunks, strict=True), 1):
        assert item["chunk"] == number and re.fullmatch(r"[0-9a-f]{16}", item["id"])
        assert _solid(result.text[item["start"]:item["end"]]) == _solid(chunk)
        assert set(item) == {"chunk", "id", "start", "end", "state"} | ({"reason"} if "reason" in item else set())
    written = json.dumps(record)
    assert not any(word in written for word in ("MARK", "meeting", "185.220", "APT29", "secret"))


def test_the_record_is_there_when_stage_3_failed(model):
    result = run_document(Document(text=_report("down")), _opts())
    stage3 = result.outcome("3")
    assert stage3.status == "failed"
    assert _states(result)[1] == ("failed", "provider_failed")


def test_no_record_when_stage_3_did_not_run(model):
    result = run_document(Document(text=_report("found")), _opts(disabled=frozenset({"2f", "3"})))
    assert "passages" not in result.outcome("3").details


@pytest.fixture()
def selection(model, monkeypatch):
    """Select mode with a candidate for every passage, the skipped ones selected from."""
    monkeypatch.setattr(tr, "retrieval_available", lambda: True)
    monkeypatch.setattr(tr, "candidates_for_chunks", lambda chunks: [
        [TtpCandidate(attack_id="T1190", name="Exploit Public-Facing Application", sources=["bm25"])]
        for _ in chunks])
    monkeypatch.setenv("TTP_SELECT_SKIPPED_CHUNKS", "true")
    return model


class _Saved(Hooks):
    def __init__(self, path):
        self.checkpoint = FileCheckpoint(path, "job")


def test_a_resumed_run_writes_the_same_record(selection, tmp_path):
    options = _opts(ttp_mode="select", verify_ttps=True)
    text = _report("found", "empty")
    witness = run_document(Document(text=text), options)
    assert _states(witness) == [
        ("techniques_only", "short"), ("read", None), ("read_empty", None), ("techniques_only", "no_signal")]

    selection.update(selections=0, die_on=2)             # dies on the last passage
    with pytest.raises(Killed):
        run_document(Document(text=text), options, _Saved(tmp_path / "c.json"))
    selection.update(die_on=None)
    again = run_document(Document(text=text), options, _Saved(tmp_path / "c.json"))

    assert again.outcome("3").counts["from_checkpoint"] == 3
    assert _record(again) == _record(witness)


def test_the_record_is_served_with_the_job(model, temp_db_client, temp_db):
    result = run_document(Document(text=_report("found")), _opts())
    with temp_db.get_conn() as conn:
        conn.execute("INSERT INTO jobs (id, original_filename, status, created_at, updated_at) VALUES (?,?,?,?,?)",
                     ("j1381", "r.txt", "for_review", temp_db.now_iso(), temp_db.now_iso()))
        conn.commit()
    worker._record_stage_report("j1381", result.stage_report())

    stages = temp_db_client.get("/api/jobs/j1381").json()["stages"]

    [stage3] = [s for s in stages if s["stage"] == "3"]
    assert stage3["passages"] == _record(result)
