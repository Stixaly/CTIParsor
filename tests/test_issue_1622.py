"""stability._present: an IoC lost at ingestion is absent when the text holds a
longer value that contains it.  The presence test is a whole-token match, as the
other stages' set membership is (#1622)."""
import pytest

from evaluation import stability


def _snap(text: str) -> stability.Snapshot:
    empty = frozenset()
    return stability.Snapshot(text=text, chunks=1, extraction=empty, merge=empty, export=empty,
                              patterns=empty, relations=empty, cited=empty)


def test_an_ip_lost_at_ingestion_is_not_present_because_a_longer_one_contains_it():
    present = stability._present(_snap("The host 192.0.2.10 beaconed."), ("ipv4", "192.0.2.1"))
    assert present["ingestion"] is False


def test_the_value_itself_is_present_at_ingestion():
    present = stability._present(_snap("The host 192.0.2.1 beaconed."), ("ipv4", "192.0.2.1"))
    assert present["ingestion"] is True
    present = stability._present(_snap("Fetched from 192.0.2.1."), ("ipv4", "192.0.2.1"))
    assert present["ingestion"] is True


@pytest.mark.parametrize("text", ["攻击者使用IP45.77.12.9进行通信。", "Beacon: C2_45.77.12.9 observed."])
def test_a_value_glued_to_a_letter_or_an_underscore_is_present(text):
    assert stability._present(_snap(text), ("ipv4", "45.77.12.9"))["ingestion"] is True
