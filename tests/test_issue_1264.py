"""Issue #1264: CVE / MITRE ids with trailing whitespace bypass dedup.

`stix_ids.named_object_id("vulnerability", value)` normalises with
`.lower().strip()`, but the Stage 4 CVE loop keyed its dedup on
`entity.value.lower()` only and built the NVD URL / `external_id` from the
raw value.  `"CVE-2024-1234"` and `"CVE-2024-1234 "` therefore produced two
`vulnerability` SDOs sharing the *same* STIX id (duplicate ids in the
bundle), and the padded one carried an invalid `external_references[0].url`
(`".../CVE-2024-1234 "`) — Stage 5 refuses the bundle as `invalid`.

Same pattern for LLM TTPs: `mid = ttp.mitre_id` was not stripped, so a
padded MITRE id (`"T1566.001 "`) landed verbatim in `external_id` and in the
attack.mitre.org URL.
"""
from __future__ import annotations

import json

from models.schemas import EntityType, RawEntity
from pipeline.stage3_llm import LLMEnrichmentResult, TTPExtracted
from pipeline.stage4_stix_mapping import build_stix_bundle
from pipeline.stage5_validation import VALIDATED, validate_bundle


def _cve_bundle(values: list[str]):
    entities = [RawEntity(value=v, entity_type=EntityType.CVE) for v in values]
    return build_stix_bundle(
        entities,
        LLMEnrichmentResult(),
        "issue_1264",
        report_text="CVE-2024-1234 was exploited.",
    )


def _vulnerabilities(bundle) -> list[dict]:
    data = json.loads(bundle.serialize())
    return [o for o in data["objects"] if o["type"] == "vulnerability"]


def test_padded_cve_dedups_to_one_vulnerability():
    """['CVE-2024-1234', 'CVE-2024-1234 '] -> exactly one vulnerability SDO,
    with a single unique id (no duplicate ids in the bundle)."""
    vulns = _vulnerabilities(_cve_bundle(["CVE-2024-1234", "CVE-2024-1234 "]))
    assert len(vulns) == 1, f"expected 1 vulnerability, got {len(vulns)}: {vulns}"
    assert len({v["id"] for v in vulns}) == 1


def test_padded_cve_first_still_dedups_and_validates():
    """Order must not matter: the padded value first must still collapse onto
    the same id, and the emitted object must carry a clean NVD URL /
    external_id and pass Stage 5."""
    bundle = _cve_bundle(["CVE-2024-1234 ", "CVE-2024-1234"])
    vulns = _vulnerabilities(bundle)
    assert len(vulns) == 1, f"expected 1 vulnerability, got {len(vulns)}: {vulns}"
    ref = vulns[0]["external_references"][0]
    assert ref["external_id"] == "CVE-2024-1234"
    assert ref["url"] == "https://nvd.nist.gov/vuln/detail/CVE-2024-1234"
    result = validate_bundle(bundle.serialize(), quiet=True)
    assert result.status == VALIDATED, f"stage5: {result.status} {getattr(result, 'errors', None)}"


def test_cve_bundle_with_padded_cve_passes_stage5():
    """End to end: a bundle containing a whitespace-padded CVE must be
    `validated` by Stage 5 (on the base commit it is `invalid`: the padded
    external_references url is 'not a uri')."""
    bundle = _cve_bundle(["CVE-2024-1234", "CVE-2024-1234 "])
    result = validate_bundle(bundle.serialize(), quiet=True)
    assert result.status == VALIDATED, f"stage5: {result.status} {getattr(result, 'errors', None)}"


def test_cve_case_and_whitespace_variants_dedup():
    """Case and surrounding whitespace are both normalised away by the id:
    'cve-2024-1234' and ' CVE-2024-1234 ' are the same vulnerability."""
    vulns = _vulnerabilities(_cve_bundle(["CVE-2024-1234", "cve-2024-1234", " CVE-2024-1234 "]))
    assert len(vulns) == 1, f"expected 1 vulnerability, got {len(vulns)}: {vulns}"


def _ttp_bundle(mitre_ids: list[str | None]):
    llm = LLMEnrichmentResult(
        ttps=[TTPExtracted(technique_name="Phishing", mitre_id=m) for m in mitre_ids],
    )
    return build_stix_bundle([], llm, "issue_1264_ttp")


def test_padded_mitre_id_is_stripped_in_external_reference():
    """A padded MITRE id ('T1566.001 ') must land stripped in external_id
    and in the attack.mitre.org URL — the raw padded value is 'not a uri'."""
    bundle = _ttp_bundle(["T1566.001 "])
    data = json.loads(bundle.serialize())
    aps = [o for o in data["objects"] if o["type"] == "attack-pattern"]
    assert len(aps) == 1
    ref = aps[0]["external_references"][0]
    assert ref["external_id"] == "T1566.001"
    assert ref["url"] == "https://attack.mitre.org/techniques/T1566/001/"
    result = validate_bundle(bundle.serialize(), quiet=True)
    assert result.status == VALIDATED, f"stage5: {result.status} {getattr(result, 'errors', None)}"


def test_padded_mitre_id_dedups_with_clean_one():
    """['T1566.001', 'T1566.001 '] resolve to the same attack-pattern id
    (attack_pattern_id strips): one object, not two."""
    bundle = _ttp_bundle(["T1566.001", "T1566.001 "])
    data = json.loads(bundle.serialize())
    aps = [o for o in data["objects"] if o["type"] == "attack-pattern"]
    assert len(aps) == 1, f"expected 1 attack-pattern, got {len(aps)}: {aps}"
    assert len({a["id"] for a in aps}) == 1
