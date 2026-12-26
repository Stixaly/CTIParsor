"""The live comparison of inference settings, from the command, against a local server (#1435)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
SAMPLES = REPO / "evaluation" / "samples" / "llm_inference"
ANSWER = json.dumps({"threat_actors": ["Copper Heron"], "malware_families": ["QuartzLoader"], "tools": [], "ttps": [],
                     "relationships": [], "ioc_associations": [], "targeted_sectors": [], "targeted_countries": [],
                     "course_of_action": []})


class _Server(ThreadingHTTPServer):
    seen: list[dict]


class _Handler(BaseHTTPRequestHandler):
    """An OpenAI-compatible server.  `max_tokens` picks the outcome: 256 is cut, 257 a refusal,
    258 prose, 259 a redirection to another host."""

    def _send(self, status: int, body: dict) -> None:
        raw = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        self._send(200, {"data": [{"id": "a-model", "owned_by": "fake"}]})

    def do_POST(self) -> None:
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.seen.append(request)  # type: ignore[attr-defined]
        limit = request["max_tokens"]
        if limit == 257:
            return self._send(400, {"error": {"message": "refused"}})
        if limit == 259:
            self.send_response(307)
            self.send_header("Location", f"http://localhost:{self.server.server_port}/v1/chat/completions")  # type: ignore[attr-defined]
            self.send_header("Content-Length", "0")
            return self.end_headers()
        content = {256: ANSWER[:-1], 258: "I cannot answer."}.get(limit, ANSWER)
        self._send(200, {
            "id": "x", "object": "chat.completion", "created": 0, "model": "a-model",
            "choices": [{"index": 0, "finish_reason": "length" if limit == 256 else "stop",
                         "message": {"role": "assistant", "content": content}}],
            "usage": {"prompt_tokens": 100, "completion_tokens": 10, "total_tokens": 110}})

    def log_message(self, *args: object) -> None:
        pass


@pytest.fixture
def server() -> Iterator[_Server]:
    httpd = _Server(("127.0.0.1", 0), _Handler)
    httpd.seen = []
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield httpd
    httpd.shutdown()
    httpd.server_close()


def _compare(tmp_path: Path, server: _Server, variants: list[dict], *args: str, **matrix: object):
    spec = {**json.loads((SAMPLES / "matrix.json").read_text(encoding="utf-8")),
            "endpoint": f"http://127.0.0.1:{server.server_port}", "model": "a-model", "variants": variants, **matrix}
    (tmp_path / "matrix.json").write_text(json.dumps(spec), encoding="utf-8")
    env = {k: v for k, v in os.environ.items()
           if not k.upper().endswith("_PROXY") and not k.startswith(("LLM_", "VLLM_"))}
    return subprocess.run(
        [sys.executable, str(REPO / "scripts" / "compare_llm_inference.py"), "--matrix", str(tmp_path / "matrix.json"),
         "--corpus", str(SAMPLES / "corpus.json"), *args],
        # Set, so that a developer's .env does not decide them.
        env={**env, "SKIP_HEAVY_MODELS": "1", "LLM_JSON_SCHEMA": "true", "VLLM_ENABLE_THINKING": "false"},
        cwd=REPO, capture_output=True, text=True, timeout=300)


def test_a_live_run_gives_a_row_per_variant_and_document(tmp_path, server):
    done = _compare(tmp_path, server, [{"variant_id": "warm", "params": {"temperature": 0.7}}],
                    "--out-dir", str(tmp_path / "out"))
    assert done.returncode == 0, done.stderr[-2000:]
    rows = [line for line in done.stdout.splitlines() if "`synthetic-" in line]
    assert len(rows) == 3 * 2 + 3                                 # the baseline twice, the variant once
    assert "| `warm` | `synthetic-loader` | 1 | ok | no |" in done.stdout
    # The names of the answer that the report does not carry are removed as in Stage 3 (3b).
    result = json.loads((tmp_path / "out" / "warm" / "result.json").read_text(encoding="utf-8"))
    loader, ransomware, nothing = result["quality"]["per_doc"]
    assert (loader["tp"], loader["fp"]) == (2, 0) and nothing["fp"] == 0 and ransomware["tp"] == 1
    assert {r["temperature"] for r in server.seen} == {0.0, 0.7} and {r["seed"] for r in server.seen} == {13}
    written = "".join(p.read_text(encoding="utf-8") for p in (tmp_path / "out").rglob("*.*"))
    assert "| `warm` | `synthetic-no-threat` | 1 | ok | no | — | — | — | 0 | 0 |" in done.stdout
    # One more call than the passes: the warm-up, which no table counts.
    assert len(server.seen) == 9 + 1 and "warm-up call=" in done.stdout
    assert "LLM_JSON_SCHEMA=true" in done.stdout
    assert "spearphishing emails" not in written and "fake (as /v1/models reports)" in written


def test_a_cut_answer_a_refusal_and_prose_are_told_apart(tmp_path, server):
    done = _compare(tmp_path, server, [{"variant_id": name, "params": {"max_output_tokens": limit}} for name, limit in
                                       (("cut", 256), ("refused", 257), ("prose", 258))],
                    "--out-dir", str(tmp_path / "out"))
    assert done.returncode == 3, done.stderr[-2000:]              # some passes were not scored
    assert "| `cut` | `synthetic-loader` | 1 | ok | yes |" in done.stdout
    assert "| `refused` | `synthetic-loader` | 1 | failed | no | — |" in done.stdout
    assert "| `prose` | `synthetic-loader` | 1 | json_error | no | — |" in done.stdout


def test_a_redirection_is_not_followed(tmp_path, server):
    done = _compare(tmp_path, server, [{"variant_id": "moved", "params": {"max_output_tokens": 259}}],
                    "--out-dir", str(tmp_path / "out"))
    assert done.returncode == 3 and "| `moved` | `synthetic-loader` | 1 | failed | no | — |" in done.stdout
    assert sum(r["max_tokens"] == 259 for r in server.seen) == 3  # one per document: none was sent again


def test_a_live_run_is_refused_before_any_call(tmp_path, server):
    out = ("--out-dir", str(tmp_path / "out"))
    assert _compare(tmp_path, server, []).returncode == 2
    absent = _compare(tmp_path, server, [], *out, model="another")
    assert absent.returncode == 1 and "does not serve 'another'" in absent.stderr
    public = _compare(tmp_path, server, [], *out, endpoint="http://example.com")
    assert public.returncode == 1 and "private host" in public.stderr
    hot = _compare(tmp_path, server, [{"variant_id": "hot", "params": {"temperature": 2.5}}], *out)
    assert hot.returncode == 1 and "temperature must be between 0 and 2" in hot.stderr
    assert server.seen == []


def test_a_document_outside_the_corpus_directory_is_refused(tmp_path):
    from evaluation.llm_inference_bench import CorpusDoc, MatrixValidationError
    from evaluation.llm_inference_live import with_texts

    (tmp_path / "in").mkdir()
    (tmp_path / "secret.txt").write_text("x", encoding="utf-8")
    (tmp_path / "in" / "a.txt").write_text("a report", encoding="utf-8")
    assert with_texts([CorpusDoc("d", input_ref="a.txt")], tmp_path / "in")[0].text == "a report"
    with pytest.raises(MatrixValidationError, match="leaves"):
        with_texts([CorpusDoc("d", input_ref="../secret.txt")], tmp_path / "in")
    with pytest.raises(MatrixValidationError, match="cannot be scored"):
        with_texts([CorpusDoc("d", text="x", gold_layers={"campaigns": ["y"]})], tmp_path)


def test_a_budget_cap_stops_a_live_run_and_results_are_not_mixed(tmp_path, server):
    out = tmp_path / "out"
    done = _compare(tmp_path, server, [], "--out-dir", str(out), "--max-total-tokens", "1")
    assert done.returncode == 1 and "> 1" in done.stderr
    sent = len(server.seen)
    out.mkdir(exist_ok=True)
    (out / "report.md").write_text("an earlier run", encoding="utf-8")
    again = _compare(tmp_path, server, [], "--out-dir", str(out))
    assert again.returncode == 1 and "is not empty" in again.stderr and len(server.seen) == sent


def test_an_exception_in_one_chunk_keeps_the_tokens_of_the_others(server, monkeypatch):
    from evaluation import llm_inference_live as live
    from pipeline import llm_stats, stage3_llm
    stage3 = object.__new__(live.LocalStage3)
    stage3._stage3, stage3._choice = stage3_llm, ("vllm", "a-model")
    stage3._default_ceiling, stage3.server_version = stage3_llm._MAX_OUTPUT_TOKENS, "fake"
    monkeypatch.setattr(stage3_llm, "_MAX_OUTPUT_TOKENS", stage3_llm._MAX_OUTPUT_TOKENS)

    def enrich(text, *_, **__):
        if "boom" in text:
            raise TimeoutError("report text that must not be written")
        return stage3_llm.LLMEnrichmentResult()

    monkeypatch.setattr(stage3_llm, "enrich_chunk", enrich)
    monkeypatch.setattr(llm_stats, "delta", lambda *_: {"provider_prompt_tokens": 7, "provider_completion_tokens": 3})
    doc = live.CorpusDoc(doc_id="d", tlp="TLP:CLEAR", text="a" * 300 + "boom")
    done = stage3(doc, {"max_chars": 300}, None, "v", 1)
    assert done.timeout and done.error == "1 of 2 calls failed: TimeoutError"
    assert (done.prompt_tokens, done.completion_tokens, done.predictions) == (7, 3, None)
