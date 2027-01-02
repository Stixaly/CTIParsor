"""Issue #1864 — a relationship the report denies is never a transitive premise (ADR-0119).

"M does not use A" plus "A exploits V" must not yield an affirmed "M targets V".
No network / no LLM.
"""
import stix2

from pipeline.stage4b_graph_completion import complete_graph


# ── helpers ───────────────────────────────────────────────────────────────────
def _rels(objs):
    return [o for o in objs if o.get("type") == "relationship"]


def _transitive(objs):
    return [o for o in _rels(objs) if str(o.get("x_inference_rule", "")).startswith("transitive:")]


def _rel(src, verb, tgt, polarity=None):
    kwargs = dict(confidence=80, allow_custom=True)
    if polarity is not None:
        kwargs["x_assertion_polarity"] = polarity
    return stix2.Relationship(src, verb, tgt, **kwargs)


def test_denied_first_premise_is_not_a_premise():
    """"Zeta Group does not use ZetaRAT" + "ZetaRAT exploits CVE" gives no "targets"."""
    actor = stix2.IntrusionSet(name="Zeta Group")
    mw = stix2.Malware(name="ZetaRAT", is_family=True)
    vuln = stix2.Vulnerability(name="CVE-2024-0001")
    r_ab = _rel(actor, "uses", mw, polarity="denied")
    r_bc = _rel(mw, "exploits", vuln)
    objs = [actor, mw, vuln, r_ab, r_bc]

    stats = complete_graph(objs)

    assert stats.transitive_added == 0
    assert _transitive(objs) == []


def test_denied_second_premise_is_not_a_premise():
    """"Zeta Group uses ZetaRAT" + "ZetaRAT does not exploit CVE" gives no "targets"."""
    actor = stix2.IntrusionSet(name="Zeta Group")
    mw = stix2.Malware(name="ZetaRAT", is_family=True)
    vuln = stix2.Vulnerability(name="CVE-2024-0001")
    r_ab = _rel(actor, "uses", mw)
    r_bc = _rel(mw, "exploits", vuln, polarity="denied")
    objs = [actor, mw, vuln, r_ab, r_bc]

    stats = complete_graph(objs)

    assert stats.transitive_added == 0
    assert _transitive(objs) == []


def test_affirmed_premises_still_compose_targets():
    """Control: both premises affirmed give one "targets" edge, as before."""
    actor = stix2.IntrusionSet(name="Zeta Group")
    mw = stix2.Malware(name="ZetaRAT", is_family=True)
    vuln = stix2.Vulnerability(name="CVE-2024-0001")
    r_ab = _rel(actor, "uses", mw)
    r_bc = _rel(mw, "exploits", vuln)
    objs = [actor, mw, vuln, r_ab, r_bc]

    stats = complete_graph(objs)

    assert stats.transitive_added == 1
    inf = _transitive(objs)
    assert len(inf) == 1
    assert inf[0].get("relationship_type") == "targets"
    assert inf[0].get("x_inference_rule") == "transitive:uses+exploits"


def test_denied_edge_still_blocks_affirmed_composition():
    """A denied "Zeta Group targets CVE" already in the bundle stops an affirmed
    composition of the same triple: the denial counts as an existing edge."""
    actor = stix2.IntrusionSet(name="Zeta Group")
    mw = stix2.Malware(name="ZetaRAT", is_family=True)
    vuln = stix2.Vulnerability(name="CVE-2024-0001")
    r_ab = _rel(actor, "uses", mw)
    r_bc = _rel(mw, "exploits", vuln)
    r_denied = _rel(actor, "targets", vuln, polarity="denied")
    objs = [actor, mw, vuln, r_ab, r_bc, r_denied]

    stats = complete_graph(objs)

    assert stats.transitive_added == 0
    assert _transitive(objs) == []


def test_affirmed_path_wins_over_denied_path_to_same_conclusion():
    """Two paths to "Zeta Group targets CVE": the denied one is listed first. Only
    the affirmed premises may be recorded in x_inferred_from."""
    actor = stix2.IntrusionSet(name="Zeta Group")
    mw_denied = stix2.Malware(name="ZetaRAT", is_family=True)
    mw_ok = stix2.Malware(name="ZetaLoader", is_family=True)
    vuln = stix2.Vulnerability(name="CVE-2024-0001")
    r_ab_denied = _rel(actor, "uses", mw_denied, polarity="denied")
    r_bc_via_denied = _rel(mw_denied, "exploits", vuln)
    r_ab_ok = _rel(actor, "uses", mw_ok)
    r_bc_ok = _rel(mw_ok, "exploits", vuln)
    objs = [actor, mw_denied, mw_ok, vuln, r_ab_denied, r_bc_via_denied, r_ab_ok, r_bc_ok]

    stats = complete_graph(objs)

    assert stats.transitive_added == 1
    inf = _transitive(objs)
    assert len(inf) == 1
    assert inf[0].get("x_inferred_from") == [r_ab_ok.id, r_bc_ok.id]
