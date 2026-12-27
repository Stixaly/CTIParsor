"""#983: the losses of Stage 1 by cause, and the menus of a captured page."""
import json
import threading
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

import pytest

from evaluation import ingestion_losses_983 as losses
from pipeline import web_capture
from pipeline.stage1f_figures import MAX_ASPECT

A4 = 595 * 842


@pytest.mark.parametrize("width,height,pages,cause", [
    (400, 300, 1, "kept"),
    (400, 300, 3, "repeated"),
    (40, 300, 1, "small"),
    (60, 60, 1, "small"),
    (-5, 300, 1, "off_page"),
    (590, 50, 1, "kept"),                                   # 11.8: a line of code captured as an image
    (48 * MAX_ASPECT + 10, 48, 1, "elongated"),
])
def test_a_figure_counts_under_the_test_that_drops_it(width, height, pages, cause):
    assert losses.figure_cause(width, height, A4, pages) == cause


def test_words_are_absent_or_broken():
    written = ["malware", "payload", "evil.example/path", "dropped", "the"]
    assert losses.word_losses(written, "malware pay\nload evil.example/pathdropped") == {
        "words": 4, "absent": 0, "broken": 3}
    assert losses.word_losses(["malware", "malware", "ransom"], "malware")["absent"] == 1


def test_a_quote_cut_by_a_side_column_is_scattered():
    quote = "The group relied on newly registered domains for each of its campaigns against the sector."
    cut = quote.replace("registered", "registered\nSide note about another report and its own infrastructure\n")
    assert losses.quote_losses([quote], f"Before. {quote} After.")["whole"] == 1
    assert losses.quote_losses([quote], cut)["scattered"] == 1
    assert losses.quote_losses([quote, "Two words"], quote.replace("campaigns", "")) == {
        "quotes": 1, "whole": 0, "scattered": 0, "missing": 1}


def test_a_running_header_is_counted_whatever_its_page_number():
    pages = [[(10.0, f"Report 2026 - {n}")] for n in range(4)] + [[(10.0, "Only once")]]
    assert losses._running_lines(pages) == 4 * len("Report 2026 - 0")


def test_the_menus_of_a_saved_page_are_counted_and_its_article_is_not(tmp_path, capsys):
    page = tmp_path / "secret-name.html"
    page.write_text("<nav>Menu item</nav><article><header>Title</header><p>Body text</p></article>"
                    "<footer>Legal</footer><img src=x>", encoding="utf-8")
    assert losses.main([str(tmp_path), "--json", str(tmp_path / "out.json")]) == 0
    [row] = json.loads((tmp_path / "out.json").read_text())
    assert (row["furniture_characters"], row["characters"], row["images_not_read"]) == (13, 26, 1)
    assert "secret-name" not in capsys.readouterr().out


def test_nothing_to_measure_is_an_error(tmp_path):
    assert losses.main([str(tmp_path)]) == 2


# ── The minimum text of a captured page ─────────────────────────────────────

_CHROMIUM_PROBLEM = web_capture.check_chromium_installed()
needs_chromium = pytest.mark.skipif(_CHROMIUM_PROBLEM is not None,
                                    reason=f"needs a real Chromium: {_CHROMIUM_PROBLEM}")
_MENU = "<nav><ul>" + "<li>Products and services</li>" * 30 + "</ul></nav>"
_HIDDEN = "<nav style='display:none'>" + "hidden " * 200 + "</nav>"


@pytest.fixture()
def site(tmp_path, monkeypatch):
    class Quiet(SimpleHTTPRequestHandler):
        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), partial(Quiet, directory=str(tmp_path)))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setattr(web_capture, "validate_url", lambda url: url)
    monkeypatch.setenv("CTIPARSOR_CAPTURE_ALLOW_DIRECT", "1")

    def write(html: str) -> str:
        (tmp_path / "page.html").write_text(f"<html><body>{html}</body></html>", encoding="utf-8")
        return f"http://127.0.0.1:{server.server_port}/page.html"

    yield write
    server.shutdown()
    server.server_close()


@needs_chromium
def test_a_page_that_rendered_only_its_menus_is_refused(site, tmp_path):
    with pytest.raises(web_capture.CaptureError, match="only the menus of the site"):
        web_capture.capture_url_to_pdf(site(_MENU + "<main></main><footer>Legal notice</footer>"), tmp_path / "o.pdf")


@needs_chromium
@pytest.mark.parametrize("html", [
    _MENU + "<main><p>" + "The group used a loader. " * 20 + "</p></main>",
    _HIDDEN + "<div>" + "The group used a loader. " * 20 + "</div>",
    "<header><main>" + "The group used a loader. " * 20 + "</main></header>",     # odd, but the article is there
    "<article><header>" + "The group used a loader. " * 20 + "</header></article>",
])
def test_a_page_with_an_article_is_captured(html, site, tmp_path):
    result = web_capture.capture_url_to_pdf(site(html), tmp_path / "o.pdf")
    assert result.rendered_chars >= 200
