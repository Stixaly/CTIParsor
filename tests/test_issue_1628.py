"""#1628 — the pronoun "Us" opening a sentence is not the United States.

spaCy tags "Us" in "Us, the researchers, observed ..." as a GPE.  The capital letter passed
the first-letter guard and the country table holds "us" (lowercased), so "Us" was shipped as
a location.  Only the abbreviation "US" names the country.

The filters are pure functions (ADR-0088), so these are tested on the functions directly.
"""
import pytest

from models.schemas import EntityType
from pipeline import ner_precision

LOCATION = EntityType.LOCATION


def test_the_pronoun_opening_a_sentence_is_not_a_place():
    assert ner_precision.refine_spacy("Us", LOCATION) == ""


@pytest.mark.parametrize("value", ["US", "U.S.", "the US", "USA"])
def test_the_country_abbreviation_is_still_a_place(value):
    """Control: the country keeps its place when it is written in capitals."""
    assert ner_precision.refine_spacy(value, LOCATION) != ""
