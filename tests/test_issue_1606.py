"""#1606 — the diagnostic cache drops its expired answers, so it does not grow without bound.

Each answer is kept per setting set, and an answer older than `_CACHE_TTL_S` is never read
again.  Before the fix nothing removed it: a process that saw many setting sets kept every one.
The clock and the probe are replaced, so no provider is called.
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from pipeline import llm_diagnostic


@pytest.fixture()
def clock(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(llm_diagnostic, "time", SimpleNamespace(monotonic=lambda: now[0]))
    monkeypatch.setattr(llm_diagnostic, "_build", lambda: {"ok": True})
    llm_diagnostic.reset_cache()
    yield now
    llm_diagnostic.reset_cache()


def test_answers_past_their_ttl_are_dropped_on_the_next_write(clock, monkeypatch):
    settings = {"key": ""}
    monkeypatch.setattr(llm_diagnostic, "_env_key", lambda: settings["key"])
    for i in range(50):
        settings["key"] = f"settings-{i}"
        llm_diagnostic.diagnostic()
    assert len(llm_diagnostic._CACHE) == 50

    clock[0] += llm_diagnostic._CACHE_TTL_S + 1
    settings["key"] = "settings-new"
    llm_diagnostic.diagnostic()

    assert list(llm_diagnostic._CACHE) == ["settings-new"]


def test_an_answer_within_its_ttl_is_kept_and_served(clock, monkeypatch):
    monkeypatch.setattr(llm_diagnostic, "_env_key", lambda: "settings")
    llm_diagnostic.diagnostic()
    clock[0] += llm_diagnostic._CACHE_TTL_S / 2
    monkeypatch.setattr(llm_diagnostic, "_build", lambda: {"ok": "rebuilt"})

    assert llm_diagnostic.diagnostic() == {"ok": True}
