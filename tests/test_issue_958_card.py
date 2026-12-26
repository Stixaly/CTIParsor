"""Issue #958 — the ledger keys the review card reads (frontend/src/components/review/noIndicator.ts)."""
from models.schemas import EntityType, RawEntity
from tests.test_ioc_role_issue_958 import _build


def test_the_ledger_says_why_an_observable_has_no_indicator():
    text = "The domain c2.evil.example was sinkholed in May.\n\nThe malware asks 8.8.8.8 for names.\n"
    _, ledger = _build([RawEntity(value="c2.evil.example", entity_type=EntityType.DOMAIN),
                        RawEntity(value="8.8.8.8", entity_type=EntityType.IPV4)], report_text=text)
    # The card finds a row by its type and value, then its object by `stix_id`.
    infos = {(e["entity_type"], e["value"]): ledger["objects"][e["stix_id"]]
             for e in ledger["entities"] if e.get("stix_id")}
    held = infos["domain", "c2.evil.example"]
    assert held["no_indicator"] == "role:neutralized" and held["role_reason"] == "sinkholed"
    assert "c2.evil.example was sinkholed" in held["role_sentence"]
    benign = infos["ipv4", "8.8.8.8"]
    assert benign["no_indicator"] == "benign" and benign["benign"] == "public_dns_resolver"
