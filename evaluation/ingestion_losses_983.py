"""What Stage 1 does not read, or reads badly, by cause (issue #983).  Measurement only.

    python -m evaluation.ingestion_losses_983 FILE_OR_FOLDER... [--json out.json]

One line per PDF or HTML file, numbered in the order given: no name, no text and no address of a report is
printed or written.  The causes come in three kinds:

- **absent**: a part of the document that no stage reads (a figure the triage drops, a scanned page read as
  text because a scanner added a footer, a table past the limits);
- **broken**: a part that is read without its structure (a page read by OCR, a table cell wrapped over lines);
- **noise**: text that is not the report's (a header repeated on the pages, the menus of a web page).

A figure counts once, under the first test of the triage that drops it.  "Text under a scan" lists each page
an image covers for at least half and that has a text layer: the two numbers (share covered, characters) are
what the scan rule is chosen on.  When a `gold.json` is beside the report, the sentences it quotes as
evidence are searched in the text read: this is the only measure of the order of the words.
"""
from __future__ import annotations

import argparse
import json
import sys
import unicodedata
from collections import Counter
from collections.abc import Iterable
from pathlib import Path

import pdfplumber
from bs4 import BeautifulSoup

from pipeline import stage1_ingestion as stage1
from pipeline import stage1f_figures as figures
from pipeline.evidence_span import locate, stated_in, words

#: A line in the margins of this share of the pages (three at least) is a running header.
_RUNNING_SHARE = 0.3
_FURNITURE = ("nav", "header", "footer", "aside")


def figure_cause(width: float, height: float, page_area: float, pages: int) -> str:
    """The test of `stage1f_figures.find_figures` that drops an image, "kept" when none does.  `width` and
    `height`: the part of the image on the page; `pages`: the pages with an image at the same place."""
    if width <= 0 or height <= 0:
        return "off_page"
    if min(width, height) < figures.MIN_SIDE_PT:
        return "small"
    area = width * height
    if area / page_area < figures.MIN_AREA_RATIO and area < figures.MIN_FIGURE_AREA_PT2:
        return "small"
    if max(width / height, height / width) > figures.MAX_ASPECT:
        return "elongated"
    return "repeated" if pages >= figures.REPEAT_PAGE_LIMIT else "kept"


def _running_lines(pages: list[list[tuple[float, str]]]) -> int:
    """The characters of the lines written again in the margins of the pages, their digits ignored."""
    seen: Counter = Counter()
    for lines in pages:
        seen.update({"".join(c for c in text if not c.isdigit()).strip() for _, text in lines})
    least = max(3, int(len(pages) * _RUNNING_SHARE))
    return sum(len(text) for lines in pages for _, text in lines
               if (key := "".join(c for c in text if not c.isdigit()).strip()) and seen[key] >= least)


def word_losses(written: list[str], read: str) -> dict[str, int]:
    """What became of the words of the document, those of four characters or more: "absent" from the text
    read, or "broken" (there, but cut by a line or glued to a neighbour)."""
    left = Counter(read.split())
    joined = "".join(read.split())
    out = {"words": 0, "absent": 0, "broken": 0}
    for word in written:
        if len(word) < 4:
            continue
        out["words"] += 1
        if left[word]:
            left[word] -= 1
        else:
            out["broken" if word in joined else "absent"] += 1
    return out


def quote_losses(quotes: Iterable[str], read: str) -> dict[str, int]:
    """What became of the sentences an annotator quoted from the document: "whole" when nine words in ten
    are found together, "scattered" when the words are all in the text but with others between them, and
    "missing" when some are not in the text.  A quote of less than three words is left out."""
    spoken = words(read)
    known = set(spoken.split())
    out = {"quotes": 0, "whole": 0, "scattered": 0, "missing": 0}
    for quote in sorted(set(quotes)):
        parts = words(quote).split()
        if len(parts) < 3:
            continue
        out["quotes"] += 1
        if locate(quote, read, min_coverage=0.9) or stated_in(quote, spoken):
            out["whole"] += 1
        else:
            out["scattered" if known.issuperset(parts) else "missing"] += 1
    return out


def _quotes_of(path: Path) -> list[str]:
    """The quotes of the gold beside a report, [] when there is none."""
    gold = path.with_name("gold.json")
    if not gold.is_file():
        return []
    techniques = json.loads(gold.read_text(encoding="utf-8")).get("techniques", [])
    return [t["quote"] for t in techniques if isinstance(t.get("quote"), str)]


def measure_pdf(path: Path) -> dict:
    """The counts of one PDF."""
    written: list[str] = []
    causes: Counter = Counter()
    elongated: list[float] = []
    under_scan: list[dict] = []
    margins: list[list[tuple[float, str]]] = []
    text_chars = scanned = blank = 0
    with pdfplumber.open(path) as pdf:
        boxes: list[list[tuple[float, float, float, float]]] = [
            [(float(i["x0"]), float(i["x1"]), float(i["top"]), float(i["bottom"])) for i in page.images]
            for page in pdf.pages]
        places: dict[tuple[int, int, int], set[int]] = {}
        for number, images in enumerate(boxes):
            for x0, x1, top, bottom in images:
                places.setdefault((round(abs(x1 - x0)), round(abs(bottom - top)), round(x0)), set()).add(number)
        for page, images in zip(pdf.pages, boxes, strict=True):
            area = float(page.width * page.height) or 1.0
            margin = stage1._page_margin(page)
            low = float(page.height) - margin
            covered = 0.0
            for x0, x1, top, bottom in images:
                width = min(float(page.width), x1) - max(0.0, x0)
                height = min(float(page.height), bottom) - max(0.0, top)
                cause = figure_cause(width, height, area,
                                     len(places[(round(abs(x1 - x0)), round(abs(bottom - top)), round(x0))]))
                causes[cause] += 1
                if cause == "elongated":
                    elongated.append(round(max(width / height, height / width), 1))
                covered += max(0.0, width) * max(0.0, height)
            chars = sum(1 for c in page.chars if not c["text"].isspace())
            text_chars += chars
            if stage1._page_is_scanned(page):
                scanned += 1
            elif chars and covered / area >= stage1._SCAN_IMAGE_COVERAGE:
                in_margin = sum(1 for c in page.chars if not c["text"].isspace()
                                and (float(c["bottom"]) <= margin or float(c["top"]) >= low))
                under_scan.append({"covered": round(min(covered / area, 1.0), 2), "chars": chars,
                                   "in_margins": in_margin})
            elif not chars:
                blank += 1
            written += [unicodedata.normalize("NFKC", w["text"]) for w in page.extract_words()]
            lines = page.extract_text_lines(return_chars=False) if chars else []
            margins.append([(float(line["top"]), line["text"]) for line in lines
                            if float(line["bottom"]) <= margin or float(line["top"]) >= low])
    read = stage1.ingest(str(path))
    return {"format": "pdf", "pages": len(margins), "characters": text_chars, "images": dict(causes),
            "elongated": sorted(elongated), "scanned_pages": scanned, "pages_without_text": blank,
            "text_under_a_scan": under_scan, "running_header_characters": _running_lines(margins),
            "word_losses": word_losses(written, unicodedata.normalize("NFKC", read)),
            "evidence_quotes": quote_losses(_quotes_of(path), read)}


def measure_html(path: Path) -> dict:
    """The counts of one saved page: its visible text, and the part of it in menus, headers and footers."""
    html = path.read_text(encoding="utf-8", errors="replace")
    whole = len("".join(stage1.html_to_text(html).split()))
    soup = BeautifulSoup(html, "html.parser")
    images = len(soup.find_all("img"))
    for tag in soup.find_all(_FURNITURE):
        if not tag.decomposed and tag.find_parent(("article", "main")) is None:
            tag.decompose()
    article = len("".join(stage1.html_to_text(str(soup)).split()))
    return {"format": "html", "characters": whole, "furniture_characters": whole - article, "images_not_read": images,
            "evidence_quotes": quote_losses(_quotes_of(path), stage1.ingest(str(path)))}


def measure(paths: list[Path]) -> list[dict]:
    """One result per PDF or HTML file of `paths` (a folder is searched), in a stable order."""
    files = [f for p in paths for f in (sorted(p.rglob("*")) if p.is_dir() else [p])
             if f.suffix.lower() in (".pdf", ".html", ".htm")]
    return [{"n": n, **(measure_pdf(f) if f.suffix.lower() == ".pdf" else measure_html(f))}
            for n, f in enumerate(files, start=1)]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("paths", nargs="+", type=Path)
    parser.add_argument("--json", type=Path, default=None)
    args = parser.parse_args(argv)
    results = measure(args.paths)
    if not results:
        print("no PDF or HTML file to measure", file=sys.stderr)
        return 2
    for result in results:
        print(json.dumps(result))
    if args.json:
        args.json.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
