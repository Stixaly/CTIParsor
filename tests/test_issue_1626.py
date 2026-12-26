"""dedup.near_duplicates: a text shorter than one 5-word shingle has no shingles,
so two identical short texts were never reported.  Equal normalised text is the
evidence there is for them (#1626)."""
from evaluation import dedup


def test_identical_short_texts_across_splits_are_reported():
    docs = {"a": ("train", "APT28 dropped WellMess."), "b": ("test", "apt28  DROPPED wellmess")}
    [pair] = dedup.near_duplicates(docs)
    assert (pair["a"], pair["b"], pair["cross"]) == ("a", "b", True)
    assert pair["jaccard"] == 1.0


def test_different_short_texts_are_not_reported():
    docs = {"a": ("train", "APT28 dropped WellMess."), "b": ("test", "APT29 dropped WellMess.")}
    assert dedup.near_duplicates(docs) == []
