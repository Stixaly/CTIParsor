"""#1219 point 1 — an embedded rule's Indicator carries the report's publication
date as `valid_from`, like the IoC Indicators, not the build time.

Before the fix, pipeline/stage4_stix_mapping.py gave the YARA/Suricata/Snort/
Sigma Indicators `valid_from=datetime.now(timezone.utc)` (l. ~3470), while the
IoC Indicators took the report's publication date (l. ~1921, ~2002) — so two
finalizes of the same content produced different bundles."""
from __future__ import annotations

from datetime import datetime, timezone

from models.schemas import EntityType, RawEntity
from pipeline.stage3_llm import IoCAssociation, LLMEnrichmentResult
from pipeline.stage4_stix_mapping import build_stix_bundle
from pipeline.temporal import Anchor

_YARA = """rule Detects_LOCKBIT_Variant
{
  strings:
    $s1 = "foo"
  condition:
    $s1
}
"""

_SURICATA = ('alert tcp $HOME_NET any -> $EXTERNAL_NET 443 '
             '(msg:"ET TROJAN LOCKBIT C2 Checkin"; sid:2030001; rev:1;)')

PUBLISHED = datetime(2024, 6, 15, tzinfo=timezone.utc)
ANCHOR = Anchor(value="2024-06-15", source="publication_meta", detail="article:published_time")


def _bundle(anchor, report_text):
    entities = [RawEntity(value="185.220.101.45", entity_type=EntityType.IPV4)]
    llm = LLMEnrichmentResult(
        malware_families=["LOCKBIT"],
        ioc_associations=[IoCAssociation(ioc_value="185.220.101.45", malware_name="LOCKBIT")],
    )
    return build_stix_bundle(entities, llm, "r", report_text=report_text, document_anchor=anchor)


def _rule_indicators(bundle, pattern_type):
    return [o for o in bundle.objects
            if o.get("type") == "indicator" and o.get("pattern_type") == pattern_type]


def _ioc_indicator(bundle):
    return next(o for o in bundle.objects
                if o.get("type") == "indicator" and o.get("pattern_type") == "stix")


def test_yara_rule_indicator_valid_from_is_the_publication_date_not_the_build_time():
    bundle = _bundle(ANCHOR, f"Prose before.\n\n{_YARA}\n\nMore prose.")
    (rule,) = _rule_indicators(bundle, "yara")
    # Was datetime.now(timezone.utc): the wall clock of the finalize, never the
    # report's own date.
    assert rule.valid_from == PUBLISHED


def test_net_rule_indicator_valid_from_is_the_publication_date():
    bundle = _bundle(ANCHOR, f"Prose.\n\n{_SURICATA}\n\nMore prose.")
    (rule,) = _rule_indicators(bundle, "suricata")
    assert rule.valid_from == PUBLISHED


def test_rule_indicator_valid_from_matches_the_ioc_indicator():
    """The same `valid_from` as the IoC Indicators: one publication date per bundle."""
    bundle = _bundle(ANCHOR, f"Prose before.\n\n{_YARA}\n\nMore prose.")
    (rule,) = _rule_indicators(bundle, "yara")
    assert rule.valid_from == _ioc_indicator(bundle).valid_from == PUBLISHED


def test_two_finalizes_of_the_same_content_agree_on_the_rule_valid_from():
    first = _rule_indicators(_bundle(ANCHOR, f"Prose.\n\n{_YARA}\n"), "yara")[0]
    second = _rule_indicators(_bundle(ANCHOR, f"Prose.\n\n{_YARA}\n"), "yara")[0]
    assert first.valid_from == second.valid_from == PUBLISHED


def test_a_file_metadata_anchor_keeps_the_build_time_fallback():
    """No publication anchor: the same fallback `_publication_time` gives the IoC
    Indicators — the build time, shared within the run, not the wall clock of
    each object."""
    bundle = _bundle(Anchor(value="2026-09-01", source="file_metadata"),
                     f"Prose.\n\n{_YARA}\n")
    (rule,) = _rule_indicators(bundle, "yara")
    assert rule.valid_from == _ioc_indicator(bundle).valid_from
    assert rule.valid_from.year >= 2026   # the build time, not a report date
