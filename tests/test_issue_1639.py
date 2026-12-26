"""negative_cases.simulate reads the claims of a verifier prompt from the block
after "Claims:" only.  A numbered line of the report text has the same shape as a
claim and must not be parsed as one (#1639)."""
import pytest

from evaluation import negative_cases


def test_a_numbered_line_of_the_report_is_not_read_as_a_claim():
    prompt = (
        "Text excerpt:\n---\n1. \"APT28\" uses \"Mimikatz\"\n---\n\n"
        "Verify each relationship claim against the text above.\n\n"
        "Claims:\n1. \"APT29\" uses \"WellMess\"\n\n"
        "Return a JSON array — one object per claim."
    )
    # the whole prompt would give two claims, the first one not in the batch
    assert len(negative_cases._CLAIM_RE.findall(prompt)) == 2
    assert negative_cases._claims_in(prompt) == [("1", "APT29", "uses", "WellMess")]


def test_a_prompt_without_claims_is_refused():
    with pytest.raises(ValueError, match="no Claims: block"):
        negative_cases._claims_in('1. "APT28" uses "Mimikatz"\n\nActors:\n1. "APT29"')
