"""Issue #1265: _read_pptx crashes with AttributeError when a valid PPTX notes
slide has no BODY placeholder.

python-pptx types ``NotesSlide.notes_text_frame`` as ``TextFrame | None`` — it
is None when the notes slide exists but carries no notes (BODY) placeholder,
which a perfectly valid .pptx may do.  stage1_ingestion.py read
``slide.notes_slide.notes_text_frame.text`` unguarded, so such a file was
rejected as "unreadable or corrupt pptx file (AttributeError: 'NoneType'
object has no attribute 'text')".
"""
from __future__ import annotations

from pathlib import Path

from pptx import Presentation
from pptx.enum.shapes import PP_PLACEHOLDER
from pptx.util import Inches

from pipeline.stage1_ingestion import _read_pptx, ingest

IOC = "185.220.101.45"
NOTE = "Presenter note: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def _strip_notes_body_placeholder(slide) -> None:
    """Remove the BODY placeholder from the slide's notes slide, leaving the
    notes slide itself in place (has_notes_slide stays True)."""
    for ph in list(slide.notes_slide.placeholders):
        if ph.placeholder_format.type == PP_PLACEHOLDER.BODY:
            ph._element.getparent().remove(ph._element)


def _add_slide(prs, text: str):
    slide = prs.slides.add_slide(prs.slide_layouts[6])          # Blank
    slide.shapes.add_textbox(Inches(1), Inches(1), Inches(6), Inches(1)).text_frame.text = text
    return slide


def _make_pptx_notes_without_body(path: Path) -> Path:
    prs = Presentation()
    slide = _add_slide(prs, f"Slide body with {IOC}.")
    _strip_notes_body_placeholder(slide)
    prs.save(str(path))
    return path


def test_notes_slide_without_body_placeholder_does_not_crash(tmp_path):
    """The bug itself: has_notes_slide is True but notes_text_frame is None,
    so the unguarded .text read raises AttributeError on the base commit."""
    path = _make_pptx_notes_without_body(tmp_path / "no_body_notes.pptx")

    reloaded = Presentation(str(path))
    slide = reloaded.slides[0]
    assert slide.has_notes_slide                       # the edge case really is one
    assert slide.notes_slide.notes_text_frame is None

    text = _read_pptx(path)                           # AttributeError before the fix
    assert "[Diapositive 1]" in text
    assert f"with {IOC}." in text
    assert "[Notes de la diapositive 1]" not in text


def test_ingest_accepts_a_pptx_whose_notes_slide_has_no_body_placeholder(tmp_path):
    """Through the public entry point the file is no longer rejected as corrupt."""
    path = _make_pptx_notes_without_body(tmp_path / "no_body_notes.pptx")
    text = ingest(str(path))                          # ValueError before the fix
    assert "[Diapositive 1]" in text and f"with {IOC}." in text
    assert "[Notes de la diapositive 1]" not in text


def test_notes_are_still_included_when_the_body_placeholder_exists(tmp_path):
    """Control: populated notes still land under [Notes de la diapositive N]."""
    prs = Presentation()
    slide = _add_slide(prs, f"Slide body with {IOC}.")
    slide.notes_slide.notes_text_frame.text = NOTE
    path = tmp_path / "with_notes.pptx"
    prs.save(str(path))

    text = _read_pptx(path)

    assert f"[Notes de la diapositive 1]\n{NOTE}" in text


def test_notes_slide_with_an_empty_body_placeholder_emits_no_notes_block(tmp_path):
    """Edge: BODY placeholder present but empty -> no crash, no notes block."""
    prs = Presentation()
    slide = _add_slide(prs, f"Slide body with {IOC}.")
    slide.notes_slide.notes_text_frame.text = "   "
    path = tmp_path / "empty_notes.pptx"
    prs.save(str(path))

    reloaded = Presentation(str(path))
    assert reloaded.slides[0].notes_slide.notes_text_frame is not None

    text = _read_pptx(path)
    assert f"with {IOC}." in text
    assert "[Notes de la diapositive 1]" not in text


def test_slide_without_any_notes_slide_is_unaffected(tmp_path):
    """Edge: has_notes_slide False -> no notes read, no crash."""
    prs = Presentation()
    _add_slide(prs, f"Plain slide with {IOC}.")
    path = tmp_path / "no_notes_slide.pptx"
    prs.save(str(path))

    text = _read_pptx(path)

    assert f"with {IOC}." in text
    assert "[Notes de la diapositive 1]" not in text


def test_only_the_bodyless_notes_slide_is_skipped_in_a_multi_slide_deck(tmp_path):
    """Edge: a deck mixing a noted slide, a body-less notes slide and a slide
    without any notes slide — each block keeps the right shape."""
    prs = Presentation()
    first = _add_slide(prs, "First slide, with notes.")
    first.notes_slide.notes_text_frame.text = NOTE
    second = _add_slide(prs, "Second slide, bodyless notes.")
    _strip_notes_body_placeholder(second)
    _add_slide(prs, "Third slide, no notes at all.")
    path = tmp_path / "mixed.pptx"
    prs.save(str(path))

    text = ingest(str(path))

    assert "First slide, with notes." in text
    assert f"[Notes de la diapositive 1]\n{NOTE}" in text
    assert "Second slide, bodyless notes." in text
    assert "[Notes de la diapositive 2]" not in text
    assert "Third slide, no notes at all." in text
    assert "[Notes de la diapositive 3]" not in text
