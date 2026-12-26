"""Outbound calls that did not follow what SECURITY.md says (#713)."""
import sys
import types

import pytest

from pipeline import stage2c_ttp_semantic as s2c
from scripts import probe_vlm_figures as probe


@pytest.fixture(autouse=True)
def _egress_open():
    """The real rule, not conftest's allow-all (same name: it overrides that fixture)."""


@pytest.fixture
def _hub(monkeypatch):
    """A fake sentence_transformers: `cached` holds the models on disk, `calls` what was asked."""
    state = types.SimpleNamespace(cached=set(), calls=[])

    class Model:
        def __init__(self, name, local_files_only=False):
            state.calls.append((name, "local" if local_files_only else "network"))
            if local_files_only and name not in state.cached:
                raise OSError("not in the cache")

    module = types.ModuleType("sentence_transformers")
    module.SentenceTransformer = Model       # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "sentence_transformers", module)
    return state


def test_a_cached_embedding_model_makes_no_request(_hub):
    _hub.cached.add("m")
    s2c._open_model("m")
    assert _hub.calls == [("m", "local")]


def test_a_missing_embedding_model_is_downloaded(_hub):
    s2c._open_model("m")
    assert _hub.calls == [("m", "local"), ("m", "network")]


@pytest.mark.parametrize("on_disk, asked", [
    ("main", [("main", "local")]),
    ("legacy", [("main", "local"), ("main", "network"), ("legacy", "local")]),
])
def test_stage_2c_loads_its_model_and_its_fallback_from_the_cache(_hub, monkeypatch, on_disk, asked):
    class Offline(sys.modules["sentence_transformers"].SentenceTransformer):
        def __init__(self, name, local_files_only=False):
            super().__init__(name, local_files_only)
            if not local_files_only:
                raise OSError("no network")

    monkeypatch.setattr(sys.modules["sentence_transformers"], "SentenceTransformer", Offline)
    monkeypatch.setattr(s2c, "_SKIP_HEAVY", False)
    monkeypatch.setattr(s2c, "_TTP_EMBEDDING_MODEL", "main")
    monkeypatch.setattr(s2c, "_LEGACY_MODEL", "legacy")
    monkeypatch.setattr(s2c, "_active_model", None)
    _hub.cached.add(on_disk)
    s2c._load_model.cache_clear()
    try:
        assert s2c._load_model() is not None
        assert (_hub.calls, s2c._active_model_name()) == (asked, on_disk)
    finally:
        s2c._load_model.cache_clear()


def test_the_figure_probe_follows_no_redirect(tmp_path, monkeypatch):
    import http.server
    import threading

    hits = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            hits.append(self.path)
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(302)
            self.send_header("Location", "/elsewhere")
            self.end_headers()

        def do_GET(self):
            hits.append(self.path)
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        monkeypatch.setattr(probe, "OLLAMA_URL", f"http://127.0.0.1:{server.server_port}/api/generate")
        png = tmp_path / "p.png"
        png.write_bytes(b"png")
        assert probe._ask_ollama(png, "m", "p")[0].startswith("ERROR")
    finally:
        server.shutdown()
        server.server_close()
    assert hits == ["/api/generate"]


@pytest.fixture
def _probe(monkeypatch, tmp_path):
    """The figure probe with one page to send, and the list of what was sent."""
    sent = []
    pdf, png = tmp_path / "r.pdf", tmp_path / "p.png"
    pdf.write_bytes(b"%PDF-")
    png.write_bytes(b"png")
    monkeypatch.setattr(probe, "_PDF2IMAGE_AVAILABLE", True)
    monkeypatch.setattr(probe, "_ANTHROPIC_AVAILABLE", True)
    monkeypatch.setattr(probe, "_top_pages",
                        lambda pdfs, n: [types.SimpleNamespace(pdf=pdf, page=1, fig_area=0.5)])
    monkeypatch.setattr(probe, "_render", lambda *a: png)
    for backend in ("ollama", "anthropic"):
        monkeypatch.setattr(probe, f"_ask_{backend}", lambda *a, b=backend: (sent.append(b) or "{}", 0.0))
    for name in ("STIX_TLP", "LLM_LOCAL_HOSTS", "NO_PROXY", "no_proxy", "OLLAMA_BASE_URL",
                 "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(name, raising=False)
    return lambda *args: (probe.main([str(pdf), *args]), sent)


@pytest.mark.parametrize("tlp", [[], ["--tlp", "AMBER"], ["--tlp", "RED"]])
def test_the_figure_probe_sends_no_marked_page_to_a_hosted_model(_probe, tlp, capsys):
    assert _probe("--backend", "anthropic", *tlp) == (2, [])
    assert "forbids" in capsys.readouterr().err


def test_the_figure_probe_sends_what_the_marking_allows(_probe):
    assert _probe("--backend", "anthropic", "--tlp", "GREEN") == (0, ["anthropic"])
    assert _probe("--tlp", "RED") == (0, ["anthropic", "ollama"])       # a local model


def test_the_figure_probe_refuses_an_unknown_marking(_probe):
    with pytest.raises(SystemExit):
        _probe("--backend", "anthropic", "--tlp", "PURPLE")
