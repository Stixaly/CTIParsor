"""funnel._pertes_entities: a prediction that matches a gold entity by one of its
surface forms is a true positive of the score, not noise.  Only a strict partial
containment of a gold form is labelled "correspondance partielle" (#1582)."""
from evaluation import funnel


def _gold():
    return [{"key": ("malware", "apt28"), "element": "APT28", "type": "malware",
             "forms": {"apt28", "fancy bear"}}]


def _pred(value, norm):
    return {"type": "malware", "norm": norm, "value": value, "stage": "2d", "source": "gliner"}


def test_a_prediction_matching_a_gold_alias_is_not_noise():
    _, bruit = funnel._pertes_entities("d1", _gold(), [_pred("Fancy Bear", "fancy bear")], {}, {})
    assert bruit == []


def test_a_strict_partial_containment_is_noise_labelled_partial():
    _, bruit = funnel._pertes_entities("d1", _gold(), [_pred("APT28 group", "apt28 group")], {}, {})
    assert [b["barriers"][0] for b in bruit] == ["correspondance partielle au gold"]


def test_a_second_name_of_an_entity_already_found_is_noise_as_in_the_score():
    preds = [_pred("APT28", "apt28"), _pred("Fancy Bear", "fancy bear")]
    _, bruit = funnel._pertes_entities("d1", _gold(), preds, {}, {})
    assert [b["barriers"][0] for b in bruit] == ["doublon d'une entité gold"]
