"""#983: the losses of Stage 1 by cause, and the menus of a captured page."""
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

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

# What counts as a menu is decided in the browser: frontend/e2e/capture-menus.spec.ts runs that script.

@pytest.mark.parametrize("characters,menus,refused", [
    (900, 850, True),           # 50 characters outside the menus
    (900, 700, False),
    (900, 5000, False),         # more than the page has: a failed count refuses nothing
    (900, None, False),
])
def test_a_page_is_refused_on_the_text_outside_its_menus(characters, menus, refused, monkeypatch, tmp_path):
    playwright = MagicMock()
    page = playwright.chromium.launch.return_value.new_context.return_value.new_page.return_value
    page.goto.return_value = SimpleNamespace(status=200, url="https://cert.example/article")
    page.inner_text.return_value = "x" * characters
    page.title.return_value = "Title"
    page.evaluate.side_effect = lambda script, *a: menus if script == web_capture._FURNITURE_CHARS_JS else 5000
    page.pdf.side_effect = lambda path, **kw: Path(path).write_bytes(b"%PDF-1.7 made")
    entered = MagicMock()
    entered.return_value.__enter__.return_value = playwright
    monkeypatch.setenv("CTIPARSOR_CAPTURE_ALLOW_DIRECT", "1")
    monkeypatch.setattr(web_capture, "_PLAYWRIGHT_AVAILABLE", True)
    monkeypatch.setattr(web_capture, "sync_playwright", entered, raising=False)
    monkeypatch.setattr(web_capture, "_resolve_all", lambda host: ["93.184.216.34"])

    def capture():
        return web_capture.capture_url_to_pdf("https://cert.example/article", tmp_path / "o.pdf")

    if refused:
        with pytest.raises(web_capture.CaptureError, match="only the menus of the site: 50 characters"):
            capture()
        page.pdf.assert_not_called()
    else:
        assert capture().rendered_chars == characters
