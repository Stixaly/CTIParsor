"""#1263 — URLs differing only in the path's case are two observables.

`_url_key` (#289) keeps the path's case, so `https://evil.example/Path` and
`https://evil.example/path` build two distinct url SCOs.  The value indexes
(`value_to_sco`, `ioc_value_by_key`, the `ioc_key` of the ioc_associations loop)
and `verify_ioc_coverage` used to key on bare `.lower()`, so both URLs shared one
index entry: both `indicates` relationships landed on the first URL's Indicator
and coverage counted `total_iocs=1`.  They now key on the URL form (`_url_key`),
so each case-distinct URL gets its own entry, Indicator and `indicates`.
"""
import json

from models.schemas import EntityType, RawEntity
from pipeline.stage3_llm import IoCAssociation, LLMEnrichmentResult
from pipeline.stage4_stix_mapping import build_stix_bundle, verify_ioc_coverage

T = EntityType

URL_UPPER = "https://evil.example/Path"
URL_LOWER = "https://evil.example/path"
REPORT = f"Alpha serves {URL_UPPER}, Beta serves {URL_LOWER}."


def _bundle_dict(bundle):
    return json.loads(bundle.serialize())


def _indicates(bundle_dict):
    """[(indicator pattern, malware name)] for every `indicates` relationship."""
    by_id = {o["id"]: o for o in bundle_dict["objects"]}
    return [
        (by_id[o["source_ref"]].get("pattern"), by_id[o["target_ref"]].get("name"))
        for o in bundle_dict["objects"]
        if o.get("type") == "relationship" and o.get("relationship_type") == "indicates"
    ]


def _url_scos(bundle_dict):
    return [o["value"] for o in bundle_dict["objects"] if o.get("type") == "url"]


def _entities(*values):
    return [RawEntity(entity_type=T.URL, value=v) for v in values]


def _llm(*pairs):
    return LLMEnrichmentResult(
        malware_families=sorted({m for _, m in pairs}),
        ioc_associations=[
            IoCAssociation(ioc_value=v, malware_name=m, relationship_type="indicates")
            for v, m in pairs
        ],
    )


def test_two_path_cases_get_distinct_indicates_and_coverage():
    entities = _entities(URL_UPPER, URL_LOWER)
    bundle = build_stix_bundle(
        entities, _llm((URL_UPPER, "Alpha"), (URL_LOWER, "Beta")), "r", report_text=REPORT)
    d = _bundle_dict(bundle)

    # Two url SCOs — that part already worked (#289)…
    assert sorted(_url_scos(d)) == sorted([URL_UPPER, URL_LOWER])
    # …but each association must reach its own URL's Indicator.
    ind = _indicates(d)
    assert len(ind) == 2
    by_malware = {name: pattern for pattern, name in ind}
    assert by_malware["Alpha"] == f"[url:value = '{URL_UPPER}']"
    assert by_malware["Beta"] == f"[url:value = '{URL_LOWER}']"
    # Two distinct Indicators, one per case-distinct URL.
    patterns = {o["pattern"] for o in d["objects"] if o.get("type") == "indicator"}
    assert patterns == {f"[url:value = '{URL_UPPER}']", f"[url:value = '{URL_LOWER}']"}

    cov = verify_ioc_coverage(entities, bundle, report_text=REPORT)
    assert cov["total_iocs"] == 2
    assert cov["with_sco"] == 2
    assert cov["with_indicator"] == 2
    assert cov["ok"] is True
    assert cov["missing_sco"] == [] and cov["missing_indicator"] == []


def test_scheme_and_host_case_still_fold_into_one_observable():
    # #289 keeps only the path's case: HTTPS://EVIL.EXAMPLE/Path is the same
    # observable as https://evil.example/Path.
    entities = _entities(URL_UPPER, "HTTPS://EVIL.EXAMPLE/Path")
    bundle = build_stix_bundle(entities, _llm((URL_UPPER, "Alpha")), "r", report_text=REPORT)
    d = _bundle_dict(bundle)
    assert _url_scos(d) == [URL_UPPER]
    assert _indicates(d) == [(f"[url:value = '{URL_UPPER}']", "Alpha")]
    cov = verify_ioc_coverage(entities, bundle, report_text=REPORT)
    assert cov["total_iocs"] == 1 and cov["with_indicator"] == 1


def test_identical_url_spellings_still_merge():
    entities = _entities(URL_UPPER, URL_UPPER)
    bundle = build_stix_bundle(entities, _llm((URL_UPPER, "Alpha")), "r", report_text=REPORT)
    d = _bundle_dict(bundle)
    assert _url_scos(d) == [URL_UPPER]
    assert _indicates(d) == [(f"[url:value = '{URL_UPPER}']", "Alpha")]
    cov = verify_ioc_coverage(entities, bundle, report_text=REPORT)
    assert cov["total_iocs"] == 1 and cov["with_indicator"] == 1


def test_an_uncovered_case_variant_still_gets_its_own_indicator():
    # Only /path is associated; /Path must still get its Indicator from the
    # remaining-IoCs loop, keyed on its own case-distinct value.
    entities = _entities(URL_UPPER, URL_LOWER)
    bundle = build_stix_bundle(entities, _llm((URL_LOWER, "Beta")), "r", report_text=REPORT)
    d = _bundle_dict(bundle)
    patterns = {o["pattern"] for o in d["objects"] if o.get("type") == "indicator"}
    assert patterns == {f"[url:value = '{URL_UPPER}']", f"[url:value = '{URL_LOWER}']"}
    cov = verify_ioc_coverage(entities, bundle, report_text=REPORT)
    assert cov["total_iocs"] == 2 and cov["with_indicator"] == 2


def test_non_url_associations_still_fold_case():
    # The fix is URL-specific: a domain association written in another case
    # still resolves to the one domain SCO.
    entities = [RawEntity(entity_type=T.DOMAIN, value="Evil-C2.example")]
    llm = LLMEnrichmentResult(
        malware_families=["Alpha"],
        ioc_associations=[IoCAssociation(ioc_value="evil-c2.EXAMPLE",
                                         malware_name="Alpha")],
    )
    bundle = build_stix_bundle(entities, llm, "r", report_text="Alpha uses evil-c2.EXAMPLE.")
    d = _bundle_dict(bundle)
    ind = _indicates(d)
    assert len(ind) == 1
    assert ind[0][1] == "Alpha"
    assert "evil-c2.example" in ind[0][0].lower()
    cov = verify_ioc_coverage(entities, bundle, report_text="Alpha uses evil-c2.EXAMPLE.")
    assert cov["total_iocs"] == 1 and cov["with_indicator"] == 1 and cov["ok"] is True
