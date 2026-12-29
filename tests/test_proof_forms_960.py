"""The form of the sentence that proves a relationship (#960)."""
from types import SimpleNamespace

import pytest

from evaluation import proof_forms_960 as pf
from evaluation import verifier_bench as vb


@pytest.mark.parametrize("quote, expected", [
    ("Alder Wolf used Oldrat.", pf.FORMS[0]),
    ("The Pack used Oldrat.", pf.FORMS[0]),                              # an alias
    ("Alder Wolf was seen again. It used Oldrat.", pf.FORMS[1]),
    ("The group used Oldrat.", pf.FORMS[2]),
    ("Alder Wolf used a remote tool.", pf.FORMS[3]),
    ("It used a remote tool.", pf.FORMS[4]),
    ("Alder Wolf used old[.]rat.", pf.FORMS[0])])                        # defanged, as reports write it
def test_the_form_follows_the_names_in_the_quote(quote, expected):
    assert pf.form_of(quote, ["Alder Wolf", "The Pack"], ["Oldrat", "old.rat"]) == expected


def test_the_share_kept_is_given_for_each_form():
    gold = {"entities": [{"value": "Alder Wolf", "aliases": ["The Pack"]}, {"value": "Oldrat"}, {"value": "Newrat"}],
            "relations": [
                {"source": "Alder Wolf", "type": "uses", "target": "Oldrat", "quote": "The Pack used Oldrat."},
                {"source": "Alder Wolf", "type": "uses", "target": "Newrat", "quote": "It used Newrat."},
                {"source": "Oldrat", "type": "related-to", "target": "Newrat"}]}
    found = pf.forms([SimpleNamespace(doc_id="a", gold=gold)])
    assert sorted(found.values()) == sorted([pf.FORMS[0], pf.FORMS[2]])

    def item(source, kind, target, verdict, category=vb.CATEGORIE_VRAIE):
        return {"doc_id": "a", "source": source, "type": kind, "target": target, "categorie": category,
                "verdicts": {"3b": vb.RETENU, "3d": verdict, "3e": vb.ERREUR}}
    report = {"barrieres": {b: {"state": vb.MESUREE} for b in vb.BARRIERES}, "items": [
        item("Alder Wolf", "uses", "Oldrat", vb.RETENU), item("Alder Wolf", "uses", "Newrat", vb.REJETE),
        item("Oldrat", "related-to", "Newrat", vb.RETENU),
        item("Oldrat", "uses", "Alder Wolf", vb.RETENU, "sens_inversé")]}
    page = pf.table(found, report)
    assert "| both names, one sentence | 1 | 1.000 | 1.000 | – |" in page
    assert "| target only | 1 | 1.000 | 0.000 | – |" in page
    assert "2 quotes. 1 relationships of the report are not among them." in page
    assert "Alder" not in page and "Kept by" not in pf.table(found)
    with pytest.raises(SystemExit, match="without --readings"):
        pf.table(found, {**report, "items": report["items"][3:]})


FAR = "This is a line of the report that names nobody. "


@pytest.mark.parametrize("text, expected", [
    ("Alder Wolf came back in May. The group used Oldrat.", pf.DISTANCES[1]),
    ("The Pack came back in May. " + FAR * 2 + "The group used Oldrat.", pf.DISTANCES[2]),
    ("Alder Wolf came back in May. " + FAR * 9 + "The group used Oldrat.", pf.DISTANCES[3]),
    ("Alder Wolf came back in May. " + FAR * 10 + "The group used Oldrat.", pf.DISTANCES[4]),
    ("Alder Wolf came back in May. " + FAR * 50 + "The group used Oldrat.", pf.DISTANCES[5]),
    ("The group used Oldrat. Alder Wolf came back in May.", pf.DISTANCES[6]),
    ("Someone came back in May. The group used Oldrat.", pf.DISTANCES[7]),
    ("Alder Wolf came back in May, and nothing else was seen.", pf.DISTANCES[8])])
def test_the_last_place_of_the_missing_name(text, expected):
    assert pf.distance_of("The group used Oldrat.", ["Alder Wolf", "The Pack"], ["Oldrat"], text) == expected


@pytest.mark.parametrize("quote, source, text, expected", [
    ("the group used Oldrat", "Alder Wolf", "Alder Wolf came back and the group used Oldrat.", pf.DISTANCES[0]),
    ("The group used Oldrat.[...]It also used Newrat here.", "Alder Wolf",
     "The group used Oldrat. Alder Wolf came back. It also used Newrat here.", pf.DISTANCES[0]),
    ("Oldrat backdoor", "Alder Wolf", "Alder Wolf came back in May. Oldrat backdoor", pf.DISTANCES[1]),
    ("The group used Oldrat.", "Mr. Wolf", "Mr. Wolf came back in May. The group used Oldrat.", pf.DISTANCES[2])])
def test_the_whole_sentence_a_short_quote_and_a_name_with_a_full_stop(quote, source, text, expected):
    assert pf.distance_of(quote, [source], ["Oldrat"], text) == expected


def test_the_distances_are_counted_without_a_name(tmp_path):
    source = tmp_path / "source.txt"
    source.write_text("Alder Wolf came back in May. The group used Oldrat.\n", encoding="utf-8")
    gold = {"entities": [], "relations": [
        {"source": "Alder Wolf", "type": "uses", "target": "Oldrat", "quote": "The group used Oldrat.",
         "anaphora": {"end": "source", "words": "The group"}},
        {"source": "Alder Wolf", "type": "uses", "target": "Oldrat", "quote": "Alder Wolf used Oldrat."}]}
    found = pf.distances([SimpleNamespace(doc_id="a", gold=gold, source=source)])
    assert found[pf.DISTANCES[1]] == {"all": 1, "anaphora": 1} and sum(r["all"] for r in found.values()) == 1
    page = pf.distance_table(found)
    assert "| 1 sentence before | 1 | 1 |" in page and "Alder" not in page
