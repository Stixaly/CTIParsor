"""Issue #1245 — GLiNER read only 384 tokens of each 1 600-char chunk: a band of
every chunk was never read.

A 1 600-char chunk is ~560 tokens of prose (~0.35 token/char), so the model cut
it at its 384-token limit and read only its first ~1 100 chars; the next
chunk started at `end - 200` (~char 1 400).  The ~1 100 → 1 400 band of every
chunk was read by no chunk at all, the truncations were counted but nothing
compensated them, and the stage still reported success.

The fix sizes the chunks in TOKENS with the model's own tokenizer, under the
384-token limit with a margin (GLINER_CHUNK_TOKENS, default 320; 0 is the kill
switch back to char-based windows), and reports any text that no window read
in full once it passes GLINER_UNREAD_WARN_RATIO (default 5 %).

The model is stubbed, as in test_stage2e_gliner.py: SKIP_HEAVY_MODELS loads no
GLiNER.  The stub's tokenizer counts ~0.35 token/char (prose density) and its
inference() reads at most 384 tokens of each chunk, warning when it cuts —
what gliner's processor does (gliner data_processing/processor.py).
"""
from __future__ import annotations

import math
import types
import warnings

import pytest

from pipeline import stage2e_gliner
from tests.test_stage2e_gliner import _default_cutoff, _pred

TOKENS_PER_CHAR = 0.35          # prose density, as in the issue
MODEL_LIMIT = 384               # gliner config.max_len


class _FakeTokenizer:
    """~0.35 token/char, HF-shaped: __call__ -> {"input_ids": [...]}, encode()."""

    def __call__(self, text, add_special_tokens=False, **kw):
        return {"input_ids": self.encode(text, add_special_tokens=add_special_tokens)}

    def encode(self, text, add_special_tokens=False):
        n = math.ceil(len(text) * TOKENS_PER_CHAR) if text else 0
        return list(range(n + (2 if add_special_tokens else 0)))


def _tokens(tok, s: str) -> int:
    return len(tok.encode(s, add_special_tokens=False))


def _chars_read(tok, chunk: str, limit: int = MODEL_LIMIT) -> int:
    """Chars of *chunk* covered by its first *limit* tokens — what the model
    really reads before it truncates the rest of the chunk."""
    lo, hi = 0, len(chunk)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if _tokens(tok, chunk[:mid]) <= limit:
            lo = mid
        else:
            hi = mid - 1
    return lo


class _TruncatingGLiNER:
    """A GLiNER that exposes its tokenizer (data_processor.transformer_tokenizer,
    the path gliner 0.2.29 uses) and reads at most MODEL_LIMIT tokens of each
    chunk, warning when it cuts, as the real processor does."""

    def __init__(self, tok, predictions=None):
        self.data_processor = types.SimpleNamespace(transformer_tokenizer=tok)
        self.predictions = predictions if predictions is not None else []
        self.calls: list[dict] = []

    def _read(self, text: str) -> list[dict]:
        n = _tokens(self.data_processor.transformer_tokenizer, text)
        if n > MODEL_LIMIT:
            warnings.warn(f"Sentence of length {n} has been truncated to {MODEL_LIMIT}",
                          UserWarning, stacklevel=2)
        return list(self.predictions)

    def inference(self, texts, labels, threshold=0.5, **kw):
        self.calls.append({"api": "inference", "texts": list(texts)})
        return [self._read(t) for t in texts]

    def predict_entities(self, text, labels, threshold=0.5, **kw):
        self.calls.append({"api": "predict_entities", "texts": text})
        if not isinstance(text, str):
            return []
        return self._read(text)


def _prose_5000() -> str:
    """Exactly 5 000 chars of word-separated prose (unique words, so a chunk
    is found in the text at one offset only), ending on a word character."""
    text = " ".join(f"tok{i}" for i in range(1000))
    return text[:4999] + "z"


def _uncovered(length: int, intervals: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """The [start, end) ranges no interval covers."""
    gaps, cursor = [], 0
    for start, end in sorted(intervals):
        if start > cursor:
            gaps.append((cursor, start))
        cursor = max(cursor, end)
    if cursor < length:
        gaps.append((cursor, length))
    return gaps


def _read_windows(model, text: str) -> list[tuple[int, int]]:
    """The (offset, read_end) of every chunk the model was given, in order:
    a chunk cut at the token limit read only its first MODEL_LIMIT tokens."""
    tok = model.data_processor.transformer_tokenizer
    cursor = 0
    windows = []
    for call in model.calls:
        texts = call["texts"] if isinstance(call["texts"], list) else [call["texts"]]
        for chunk in texts:
            off = text.find(chunk, cursor)
            assert off >= 0, "chunk not found in the text from the cursor"
            cursor = off
            windows.append((off, off + _chars_read(tok, chunk)))
    return windows


@pytest.fixture()
def _token_model(monkeypatch):
    """The truncating stub as the GLiNER model, with its fake tokenizer."""
    model = _TruncatingGLiNER(_FakeTokenizer())
    monkeypatch.setattr(stage2e_gliner, "_load_gliner", lambda: model)
    monkeypatch.setattr(stage2e_gliner, "get_threshold", _default_cutoff)
    monkeypatch.setattr(stage2e_gliner, "_GLINER_LABELS", ["targeted sector", "targeted country"])
    return model


def test_every_char_of_a_5000_char_text_is_read_by_at_least_one_chunk(_token_model):
    """The acceptance test of #1245: 5 000 chars of prose at ~0.35 token/char,
    every character inside at least one window the model really read (a window
    the model truncated counts only up to its last read token)."""
    text = _prose_5000()
    assert len(text) == 5000

    run = stage2e_gliner.run_gliner(text)

    windows = _read_windows(_token_model, text)
    assert windows, "the model was given no chunk"
    gaps = _uncovered(len(text), windows)
    unread = sum(b - a for a, b in gaps)
    assert gaps == [], f"{unread} chars in no window the model read: {gaps[:5]}"
    assert run.truncated_chunks == 0


def test_chunks_are_sized_in_tokens_under_the_limit_and_cover_the_text(_token_model):
    """With the model's tokenizer, every window stays under GLINER_CHUNK_TOKENS
    (hence under the 384 limit, read in full) and consecutive windows overlap."""
    tok = _token_model.data_processor.transformer_tokenizer
    text = _prose_5000()

    chunks = list(stage2e_gliner._iter_chunks(text, tok))

    assert len(chunks) > 1
    for chunk, off in chunks:
        assert text[off:off + len(chunk)] == chunk
        assert _tokens(tok, chunk) <= stage2e_gliner._CHUNK_TOKENS
    assert _uncovered(len(text), [(off, off + len(c)) for c, off in chunks]) == []
    for (c1, o1), (_, o2) in zip(chunks, chunks[1:], strict=False):
        assert o2 < o1 + len(c1), "consecutive windows do not overlap"


def test_the_kill_switch_zero_chunk_tokens_falls_back_to_char_windows(monkeypatch):
    """GLINER_CHUNK_TOKENS=0: the previous char-based windows apply, even with
    a tokenizer at hand."""
    text = _prose_5000()
    monkeypatch.setattr(stage2e_gliner, "_CHUNK_TOKENS", 0)
    assert list(stage2e_gliner._iter_chunks(text, _FakeTokenizer())) == list(stage2e_gliner._iter_chunks(text))


def test_without_a_tokenizer_the_char_windows_apply():
    text = _prose_5000()
    assert list(stage2e_gliner._iter_chunks(text, None)) == list(stage2e_gliner._iter_chunks(text))


def test_the_iteration_ends_on_a_word_longer_than_the_budget(monkeypatch):
    """One 5 000-char blob (base64-like): pieces of the budget, no infinite loop (#1791)."""
    monkeypatch.setattr(stage2e_gliner, "_CHUNK_TOKENS", 10)
    monkeypatch.setattr(stage2e_gliner, "_OVERLAP_TOKENS", 2)
    chunks = list(stage2e_gliner._iter_chunks("x" * 5000, _FakeTokenizer()))
    assert {len(t) for t, _ in chunks[:-1]} == {28}             # 10 tokens at 0.35 token/char
    assert chunks[-1][1] + len(chunks[-1][0]) == 5000


def test_unread_text_is_reported_above_the_threshold(_token_model, monkeypatch):
    """Char-based fallback (kill switch) with a truncating model: the share of
    text no window read in full reaches the stage note above the threshold,
    and stays out of it below."""
    monkeypatch.setattr(stage2e_gliner, "_CHUNK_TOKENS", 0)     # char windows of 1 600
    text = _prose_5000()

    run = stage2e_gliner.run_gliner(text)

    assert run.truncated_chunks > 0
    assert run.unread_chars > 0 and run.unread_ratio > 0.05
    assert "read by no chunk" in run.note()

    monkeypatch.setattr(stage2e_gliner, "_UNREAD_WARN_RATIO", 0.99)
    assert "read by no chunk" not in stage2e_gliner.run_gliner(text).note()


def test_entities_are_still_extracted_with_token_sized_chunks(_token_model):
    _token_model.predictions = [_pred("targeted sector", 0.9, "healthcare")]
    run = stage2e_gliner.run_gliner(_prose_5000())
    assert [r.value for r in run.entities] == ["healthcare"]
    assert run.chunks > 1 and run.answered == run.chunks and run.failure() == ""


def test_the_default_budget_sits_under_the_model_limit_with_a_margin():
    assert 0 < stage2e_gliner._CHUNK_TOKENS < stage2e_gliner._MODEL_TOKEN_LIMIT
    assert 0 < stage2e_gliner._OVERLAP_TOKENS < stage2e_gliner._CHUNK_TOKENS
    assert 0 < stage2e_gliner._UNREAD_WARN_RATIO < 1


class _NoTokenizerGLiNER:
    """A model that exposes no tokenizer."""

    def inference(self, texts, labels, threshold=0.5, **kw):
        return [[] for _ in texts]


@pytest.mark.parametrize("length, unmeasured", [(5000, True), (385, True), (384, False)])
def test_without_a_tokenizer_the_share_read_is_said_to_be_unmeasured(monkeypatch, length, unmeasured):
    """A window over 384 chars may hold more than 384 tokens and be cut; with no
    tokenizer nothing measures it, and the note says so instead of nothing."""
    monkeypatch.setattr(stage2e_gliner, "_load_gliner", lambda: _NoTokenizerGLiNER())
    monkeypatch.setattr(stage2e_gliner, "get_threshold", _default_cutoff)
    monkeypatch.setattr(stage2e_gliner, "_GLINER_LABELS", ["targeted sector"])

    run = stage2e_gliner.run_gliner(_prose_5000()[:length])

    assert run.unread_unmeasured is unmeasured
    assert ("not measured (no tokenizer)" in run.note()) is unmeasured
    assert run.failure() == ""


def test_with_a_tokenizer_the_share_read_is_measured_even_under_the_kill_switch(_token_model, monkeypatch):
    monkeypatch.setattr(stage2e_gliner, "_CHUNK_TOKENS", 0)
    run = stage2e_gliner.run_gliner(_prose_5000())
    assert run.unread_unmeasured is False
    assert "not measured" not in run.note()
