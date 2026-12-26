"""annoctr.locate_mentions: a passage the text repeats gets both offsets, and two
techniques annotated on one passage keep the same one (#1617)."""
from evaluation.annoctr import Mention, locate_mentions


def _mention(label, left, surface, right=""):
    return Mention(label=label, surface=surface, kind="explicit", context_left=left, context_right=right)


def test_a_repeated_caption_gets_its_own_offset():
    text = "![Figure 8: Macro code](a.jpg)\n\nFigure 8: Macro code\n"
    alt, caption = _mention("T1059", "![Figure 8: ", "Macro code"), _mention("T1059", "Figure 8: ", "Macro code")
    assert locate_mentions(text, [alt, caption]) == 0
    assert (alt.start, caption.start) == (text.index("Macro"), text.rindex("Macro"))


def test_two_techniques_of_one_passage_share_its_offset():
    text = "The executed macros were signed. Later, the executed macros were removed."
    both = [_mention(t, "The ", "executed macros", " were signed") for t in ("T1059", "T1204")]
    assert locate_mentions(text, both) == 0
    assert [m.start for m in both] == [4, 4]
