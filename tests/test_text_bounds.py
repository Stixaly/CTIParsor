"""Three bounds: a message cut to its length, the pages that carry the UI's policy, the alias pass."""
from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import api.main as main
from pipeline import llm_diagnostic, stage2g_alias_list, vlm
from pipeline.redact import MAX_CHARS, cut, redact

VALUE = "Zq7Wv3Kx9Rt5Ym1Np8Jd"


@pytest.mark.parametrize("clean", [redact, vlm._redact, llm_diagnostic._redact])
@pytest.mark.parametrize("before, value", [
    ("bearer ", VALUE), ("Authorization: Bearer ", VALUE), ("Authorization: Basic ", VALUE), ("api_key=", VALUE),
    ("https://", f"{VALUE}:{VALUE}@host/x"), ("https://user:", f"{VALUE}@host/x"), ("user:", f"{VALUE}@host"),
])
def test_a_cut_message_ends_without_the_start_of_a_credential(clean, before, value):
    for kept in range(1, len(value) + 1):          # how much of the value is before the cut
        text = ("x " * MAX_CHARS)[:MAX_CHARS - len(before) - kept] + before + value + " end"
        if kept == 1:                              # one letter proves nothing: look at the end of the message
            assert not clean(text).endswith(before + value[0]), text[-60:]
        else:
            assert VALUE[:2] not in clean(text), clean(text)[-60:]


@pytest.mark.parametrize("clean", [redact, vlm._redact, llm_diagnostic._redact])
@pytest.mark.parametrize("scheme", ["Basic", "Bearer", "Digest"])
def test_the_value_after_a_scheme_is_taken_out(clean, scheme):
    assert VALUE not in clean(f"401: Authorization: {scheme} {VALUE} refused")
    assert VALUE not in clean(f'{{"authorization": "{scheme} {VALUE}"}}')


@pytest.mark.parametrize("clean", [redact, vlm._redact, llm_diagnostic._redact])
@pytest.mark.parametrize("text", [f"key sk-{VALUE} refused", f"GET https://h.example/x?key={VALUE} failed", f"https://{VALUE}@h.example/x"])
def test_the_three_functions_know_the_same_shapes(clean, text):
    assert VALUE not in clean(text)


def test_a_key_with_a_known_prefix_is_not_left_at_the_cut():
    for kept in range(1, len(VALUE) + 1):
        text = ("x " * MAX_CHARS)[:MAX_CHARS - 4 - kept] + " sk-" + VALUE
        assert "sk-" not in redact(text), kept


def test_a_message_that_is_not_cut_is_left_as_it_is():
    for text in ("missing bearer tok", "listening on host:8000", "x" * MAX_CHARS, ""):
        assert cut(text, MAX_CHARS) == text
    assert cut("word " * 1000, 50) == ("word " * 10)
    assert len(redact("x" * (MAX_CHARS + 5))) == MAX_CHARS


@pytest.fixture
def ui(tmp_path):
    """The app's policy middleware and its static mount, on a page of its own: `frontend/dist` may not be built."""
    (tmp_path / "index.html").write_text("<!doctype html><title>ui</title>", encoding="utf-8")
    app = FastAPI()
    app.middleware("http")(main.content_security_policy_on_ui_pages)
    app.mount("/", main._SPAStaticFiles(directory=str(tmp_path), html=True))
    return TestClient(app)


@pytest.mark.parametrize("path", ["/", "/review/x", "/apiary", "/apix/y", "/docsfoo", "/redocx", "/docs/x", "/redoc/x",
                                  "/docs%3Fx", "/api%3Fx", "/redoc%23x"])
def test_every_page_of_the_ui_carries_the_policy(ui, path):
    response = ui.get(path)
    assert response.status_code == 200 and "text/html" in response.headers["content-type"]
    assert response.headers["content-security-policy"] == main._UI_CSP


@pytest.mark.parametrize("path", ["/docs", "/redoc", "/docs/oauth2-redirect"])
def test_the_api_reference_pages_keep_their_own_scripts(ui, path):
    assert "content-security-policy" not in ui.get(path).headers


def test_the_api_reference_paths_are_those_of_the_app():
    assert {main.app.docs_url, main.app.redoc_url, main.app.swagger_ui_oauth2_redirect_url} <= main._CSP_EXEMPT_PATHS


def test_an_unknown_api_path_is_not_a_page(ui):
    assert ui.get("/api/unknown").status_code == 404


def test_the_alias_pass_folds_the_report_once(monkeypatch):
    calls = []
    fold = stage2g_alias_list._fold_fr_for_match

    def counted(text):
        calls.append(len(text))
        return fold(text)

    text = "".join(f"The malware Tool{i} (aka Alias{i}) was seen. " for i in range(50))
    monkeypatch.setattr(stage2g_alias_list, "_fold_fr_for_match", counted)
    found = stage2g_alias_list.extract_alias_list_entities(text)
    assert {"Tool0", "Alias0", "Tool49", "Alias49"} <= {e.value for e in found}
    assert calls.count(len(text)) == 1
