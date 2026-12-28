"""The most pixels one PDF page is rendered to.

A page's size is what its file declares, so the memory a rendering takes is
bounded here, before poppler (OCR) or pypdfium2 (figures) is called.
"""
from __future__ import annotations

import math
from typing import Any

from pdfminer.pdftypes import resolve1

#: Pixels of one rendered page.  An A0 poster at 150 DPI is 35 million; an A4 page
#: at 300 DPI is 8.7 million.
MAX_RENDER_PIXELS = 40_000_000

#: Below this resolution a page is skipped rather than rendered.
MIN_RENDER_DPI = 72


def _page_points(page: Any) -> tuple[float, float]:
    """Width and height of the whole page, in default user space units times /UserUnit."""
    box = getattr(page, "mediabox", None)
    if box is None:
        width, height = getattr(page, "width", 0), getattr(page, "height", 0)
    else:
        width, height = box[2] - box[0], box[3] - box[1]
    unit = 1.0
    attrs = getattr(getattr(page, "page_obj", None), "attrs", None)
    if attrs and "UserUnit" in attrs:
        try:
            unit = max(1.0, float(resolve1(attrs["UserUnit"])))
        except (TypeError, ValueError):
            pass
    return abs(float(width)) * unit, abs(float(height)) * unit


def page_pixels(page: Any, dpi: int) -> int:
    """Pixels of `page` rendered at `dpi`, each side rounded up."""
    width, height = _page_points(page)
    return max(1, math.ceil(width * dpi / 72)) * max(1, math.ceil(height * dpi / 72))


def render_dpi(page: Any, dpi: int) -> int | None:
    """`dpi`, or the highest resolution below it at which `page` fits
    MAX_RENDER_PIXELS; None when that is under MIN_RENDER_DPI."""
    width, height = _page_points(page)
    area = width * height
    if not math.isfinite(area):
        return None
    fitted = dpi
    if area > 0:
        fitted = min(dpi, int(72 * math.sqrt(MAX_RENDER_PIXELS / area)))
    # Each side is rounded up to a whole pixel, which a very narrow page feels.
    while fitted >= MIN_RENDER_DPI and page_pixels(page, fitted) > MAX_RENDER_PIXELS:
        fitted -= 1
    return fitted if fitted >= min(dpi, MIN_RENDER_DPI) else None
