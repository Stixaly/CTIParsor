"""Issue #1116 — html_to_text() inserted a "\n" before and after every block
tag with insert_before/insert_after.  Each insertion is O(number of siblings),
so a page of N blocks cost O(N^2): 2 500 <p> read in 0.6 s, 20 000 in 33 s.

The rewrite walks the tree once and emits the same separators, so the output
is byte-for-byte identical and the cost is linear.  Two tests pin that:
`test_output_is_byte_for_byte_identical` against the previous implementation
on a corpus (synthetic edge cases plus the repo's own HTML files), and
`test_read_time_grows_linearly_with_page_size`, which compares the time of a
4x larger page with a 4x smaller one — no absolute limit, only a growth
factor far below the quadratic one.
"""
from __future__ import annotations

import time
from pathlib import Path

from bs4 import BeautifulSoup

from pipeline import stage1_ingestion as s1

REPO = Path(__file__).resolve().parent.parent


def _previous_html_to_text(html: str) -> str:
    """The implementation before #1116: insert_before/insert_after per block tag."""
    soup = BeautifulSoup(html, "html.parser")
    for tag in soup(["script", "style", "noscript", "template"]):
        tag.decompose()
    s1._html_data_rows(soup)
    for tag in soup.find_all(s1._HTML_BLOCKS):
        if tag.name == "br":
            tag.replace_with("\n")
            continue
        tag.insert_before("\n")
        tag.insert_after("\n")
    return soup.get_text()


_CORPUS = [
    "",
    "plain text, no markup at all",
    "<p>one paragraph</p>",
    "<p>C2: https://evil.test/down<span>load</span>/payload.exe</p>"
    "<p>Used by <b>APT</b><i>29</i>.<br>Next line</p><ul><li>a</li><li>b</li></ul>",
    "<div><div><div><p>deep</p></div></div></div>",
    "<div>a<p>b</p>c<span>d</span>e</div>",
    "<html><head><title>T</title><meta charset='utf-8'><style>p{color:red}</style>"
    "<script>var x = '<p>not text</p>';</script></head><body><p>body</p></body></html>",
    "<noscript><p>no js</p></noscript><template><div>tpl</div></template><p>after</p>",
    "<!-- a comment --><p>text<!-- inner --></p><?pi data?><!DOCTYPE html>",
    "<p>a<![CDATA[cd]]>b</p>",
    "<rt>ruby</rt><p>after ruby</p>",
    "<p>entities: &amp; &lt; &gt; &#233; &nbsp;</p>",
    "<p>line\nbreak\tand   spaces</p>",
    "<table><tr><td>A1</td><td>B1</td></tr><tr><td>A2</td><td>B2</td></tr></table>",
    "<table><tr><td rowspan='2'>A1</td><td>B1</td></tr><tr><td>B2</td></tr></table>",
    "<table><tr><td><p>cell</p><p>blocks</p></td><td>x</td></tr></table>",
    "<table><tr><td>text <div>layout</div> mixed</td></tr></table>",
    "<table><tr><td></td><td>   </td></tr></table><p>after empty table</p>",
    "<ul><li>a<ul><li>b</li></ul></li><li>c</li></ul>",
    "<h1>H</h1><h2>h2</h2><blockquote>q</blockquote><pre>pre\n  text</pre>",
    "<hr><p>after hr</p>",
    "<p>unclosed",
    "<br><br><p>x</p>",
    "<div>" + "<p>row</p>" * 50 + "</div>",
    "<span>inline</span> only",
    "<p>a</p><!-- c --><p>b</p>",
    "<form><input value='v'><select><option>o1</option><option>o2</option></select></form>",
    "<p>" + "word " * 200 + "</p>",
]


def _repo_html_files() -> list[Path]:
    return [
        REPO / "frontend" / "index.html",
        REPO / "frontend" / "public" / "stix-viz" / "stix-viz.html",
    ]


def test_output_is_byte_for_byte_identical_on_the_corpus():
    docs = list(_CORPUS)
    for path in _repo_html_files():
        docs.append(path.read_text(encoding="utf-8"))
    for i, doc in enumerate(docs):
        assert s1.html_to_text(doc) == _previous_html_to_text(doc), f"corpus case {i}"


def test_output_is_byte_for_byte_identical_on_a_generated_page():
    # A page shaped like a real report: mixed blocks, a table, inline markup.
    parts = ["<html><head><title>Report</title></head><body>"]
    for n in range(200):
        parts.append(f"<h2>Section {n}</h2><p>APT{n % 7} used <b>malware</b> and "
                     f"<a href='https://x.test/{n}'>https://x.test/{n}</a>.<br>Line two.</p>")
        if n % 5 == 0:
            parts.append("<table><tr><td>IP</td><td>185.220.101.45</td></tr>"
                         "<tr><td>Hash</td><td>e3b0c44</td></tr></table>")
        if n % 10 == 0:
            parts.append(f"<ul><li>item {n}</li><li>item {n + 1}</li></ul>")
    parts.append("</body></html>")
    doc = "".join(parts)
    assert s1.html_to_text(doc) == _previous_html_to_text(doc)


def _page(n_paragraphs: int) -> str:
    return "<html><body>" + "".join(f"<p>Paragraph number {i} of the report.</p>"
                                   for i in range(n_paragraphs)) + "</body></html>"


def _best_time(n_paragraphs: int, runs: int = 2) -> float:
    return min(
        (lambda t0: (s1.html_to_text(_page(n_paragraphs)), time.monotonic() - t0)[1])(time.monotonic())
        for _ in range(runs)
    )


def test_read_time_grows_linearly_with_page_size():
    small, big = 2_000, 8_000          # the big page is 4x the small one
    t_small = _best_time(small)
    t_big = _best_time(big)
    assert t_small > 0
    # Linear growth gives a ratio near 4; the previous O(N^2) behaviour gave
    # ~16 or more on the same sizes (measured 21x on 2 500 -> 10 000).
    assert t_big < 12 * t_small, f"{big} paragraphs took {t_big:.2f}s vs {t_small:.2f}s for {small}"
