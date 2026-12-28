"""Mesure initiale de l'effort de revue (issue #946, tranche 1.2) — tests déterministes.

Base synthétique (`temp_db`) : un job, des entités, des décisions journalisées avec
des horodatages connus via `decisions.record()`, un gold in-house minimal en
`tmp_path`.  On vérifie le calcul des durées (active vs pauses), des comptes
par type d'action, de la part en lot, des ajouts/modifications via audit_events,
et la précision/le rappel après revue quand le gold correspond.
"""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest

from evaluation import review_effort
from pipeline import decisions

_T0 = datetime(2026, 12, 22, 10, 0, tzinfo=timezone.utc)


def _ts(seconds: float) -> str:
    return (_T0 + timedelta(seconds=seconds)).isoformat()


def _job(db, job_id="job-946", filename="rapport-x.txt"):
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO jobs (id, original_filename, status, report_text, created_at, updated_at) "
            "VALUES (?,?,?,?,?,?)",
            (job_id, filename, "for_review", "APT29 used WellMess.", db.now_iso(), db.now_iso()),
        )
        conn.commit()
    return job_id


def _entity(db, job_id, *, value="WellMess", etype="malware", accepted=None, origin=None,
            source="gliner"):
    eid = str(uuid4())
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO entities (id, job_id, value, entity_type, context, confidence, accepted, "
            "source, decision_origin) VALUES (?,?,?,?,?,?,?,?,?)",
            (eid, job_id, value, etype, "", 0.5, accepted, source, origin),
        )
        conn.commit()
    return eid


def _rel(db, job_id, *, source="WellMess", rtype="uses", target="ADFS", accepted=None, origin=None):
    rid = str(uuid4())
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO relationships (id, job_id, source_value, relationship_type, target_value, "
            "accepted, decision_origin) VALUES (?,?,?,?,?,?,?)",
            (rid, job_id, source, rtype, target, accepted, origin),
        )
        conn.commit()
    return rid


def _decide(db, kind, where, params, *, accepted, origin, at) -> int:
    with db.get_conn() as conn:
        n = decisions.record(conn, kind, where, params, accepted=accepted, origin=origin, decided_at=at)
        conn.commit()
    return n


def _audit(db, job_id, method, route, target_id="x"):
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO audit_events (at, auth, method, route, target, status, outcome) "
            "VALUES (?,?,?,?,?,?,?)",
            (_ts(30), "session", method, route,
             json.dumps({"job_id": job_id, "entity_id": target_id}), 200, "ok"),
        )
        conn.commit()


def _gold_root(tmp_path: Path, doc_id="rapport-x") -> Path:
    folder = tmp_path / doc_id
    folder.mkdir(parents=True)
    (folder / "source.pdf").write_bytes(b"%PDF-1.4 fake")
    (folder / "gold.json").write_text(json.dumps({
        "doc_id": doc_id,
        "status": "gold",
        "layers": ["entities", "relations"],
        "entities": [{"type": "malware", "value": "WellMess"}],
        "relations": [{"source": "WellMess", "type": "uses", "target": "ADFS"}],
    }), encoding="utf-8")
    return tmp_path


# ── session_stats (pur) ─────────────────────────────────────────────────────

def test_session_stats_active_vs_pauses():
    times = [_T0, _T0 + timedelta(seconds=60), _T0 + timedelta(seconds=120),
             _T0 + timedelta(seconds=720), _T0 + timedelta(seconds=750)]
    s = review_effort.session_stats(times, pause_threshold=300)
    assert s["decisions"] == 5
    assert s["span_s"] == 750
    assert s["pauses"] == 1                      # l'écart de 600 s > 300 s
    assert s["pause_s"] == 600
    assert s["active_s"] == 150                 # 60 + 90 entre les décisions rapprochées
    assert review_effort.session_stats([_T0], 300)["span_s"] == 0.0
    assert review_effort.session_stats([], 300)["decisions"] == 0
    with pytest.raises(ValueError):
        review_effort.parse_ts("pas une date")


# ── rapport complet sur base synthétique ─────────────────────────────────────

def test_report_counts_duration_bulk_and_gold(temp_db, tmp_path):
    gold_root = _gold_root(tmp_path)
    job = _job(temp_db)
    e1 = _entity(temp_db, job, value="WellMess", etype="malware")
    e2 = _entity(temp_db, job, value="NotAMalware", etype="malware")
    e3 = _entity(temp_db, job, value="ExtraTool", etype="tool", source="manual")
    _rel(temp_db, job, accepted=1, origin=decisions.DEFAULT)  # r1 : relation déjà acceptée (default)
    r2 = _rel(temp_db, job, source="ExtraTool", rtype="drops", target="ADFS", accepted=None)

    assert _decide(temp_db, "entity", "id=?", (e1,), accepted=True, origin=decisions.HUMAN, at=_ts(0)) == 1
    # une décision automatique ne compte pas dans la session humaine
    assert _decide(temp_db, "entity", "id=?", (e2,), accepted=True, origin=decisions.AUTO_POLICY, at=_ts(30)) == 1
    assert _decide(temp_db, "entity", "id=?", (e2,), accepted=False, origin=decisions.HUMAN, at=_ts(60)) == 1
    # accept en lot à t=120 : e3 est la seule ligne encore en attente
    assert _decide(temp_db, "entity", "job_id=? AND accepted IS NULL", (job,),
                   accepted=True, origin=decisions.HUMAN_BULK, at=_ts(120)) == 1
    assert _decide(temp_db, "relationship", "id=?", (r2,), accepted=True, origin=decisions.HUMAN, at=_ts(720)) == 1
    assert _decide(temp_db, "entity", "id=?", (e2,), accepted=None, origin=decisions.HUMAN, at=_ts(750)) == 1

    _audit(temp_db, job, "PATCH", "/api/jobs/{job_id}/entities/{entity_id}", e1)
    _audit(temp_db, job, "POST", "/api/jobs/{job_id}/entities", e3)
    _audit(temp_db, job, "POST", "/api/jobs/{job_id}/relationships", r2)
    _audit(temp_db, "autre-job", "PATCH", "/api/jobs/{job_id}/entities/{entity_id}")  # hors périmètre

    report = review_effort.build_report(temp_db.get_conn(), gold_root=gold_root, pause_threshold=300)
    assert len(report["jobs"]) == 1
    r = report["jobs"][0]
    assert r["rapport"] == "rapport-x.txt"
    assert r["decisions"] == 6                   # 5 humaines + 1 auto_policy
    assert (r["accept"], r["refus"], r["reset"]) == (4, 1, 1)  # dont 1 accept auto_policy
    assert r["origins"] == {"human": 4, "human_bulk": 1, "auto_policy": 1}
    assert r["human"] == 5 and r["bulk"] == 1
    assert r["part_lot"] == 0.2
    assert r["span_s"] == 750 and r["active_s"] == 150 and r["pauses"] == 1 and r["pause_s"] == 600
    assert r["ajouts_manuels"] == 2               # via audit_events (POST)
    assert r["ajouts_manuels_source"] == "audit_events"
    assert r["modifications"] == 1               # via audit_events (PATCH)
    assert r["gold"] == "rapport-x"
    # après revue (accepted=1) : entités WellMess (tp) + ExtraTool (fp) ; relations 2 triples, 1 tp
    assert r["entities"] == {"tp": 1, "fp": 1, "fn": 0, "precision": 0.5, "recall": 1.0, "f1": 0.6667}
    assert r["relations"] == {"tp": 1, "fp": 1, "fn": 0, "precision": 0.5, "recall": 1.0, "f1": 0.6667}
    t = report["totals"]
    assert t["jobs"] == 1 and t["decisions"] == 6 and t["jobs_avec_gold"] == 1
    assert t["part_lot"] == 0.2 and t["span_s"] == 750 and t["active_s"] == 150
    assert t["entities_apres_revue"]["precision"] == 0.5
    # le rapport reste sérialisable en JSON (commande --json)
    json.dumps(report, default=str)
    table = review_effort.format_table(report)
    assert "TOTAL (1 rapports)" in table and "rapport-x.txt" in table
    assert "entités    P 0.5000" in table
    md = review_effort.format_markdown(report)
    assert "| rapport | job |" in md and "rapport-x.txt" in md


_GROUP = "intrusion-set--00000000-0000-4000-8000-000000000001"
_MALWARE = "malware--00000000-0000-4000-8000-000000000002"


def _export(*, wrong=False, target=_MALWARE, verdict="validated", mode="all"):
    objects = [{"type": "report", "id": "report--00000000-0000-4000-8000-000000000006", "name": "r",
                "x_ctiparsor_validation": verdict, "x_ctiparsor_export_mode": mode},
               {"type": "ipv4-addr", "id": "ipv4-addr--00000000-0000-4000-8000-000000000007", "value": "198.51.100.7"},
               {"type": "attack-pattern", "id": "attack-pattern--00000000-0000-4000-8000-000000000008", "name": "t",
                "external_references": [{"source_name": "mitre-attack", "external_id": "T1059"}]},
               {"type": "intrusion-set", "id": _GROUP, "name": "Glass Heron"},
               {"type": "malware", "id": _MALWARE, "name": "WellMess"},
               {"type": "relationship", "id": "relationship--00000000-0000-4000-8000-000000000003",
                "relationship_type": "uses", "source_ref": _GROUP, "target_ref": target}]
    if wrong:
        objects.append({"type": "malware", "id": "malware--00000000-0000-4000-8000-000000000004", "name": "Nothing"})
    return {"type": "bundle", "id": "bundle--00000000-0000-4000-8000-000000000005", "objects": objects}


def _bundle_args(tmp_path, bundle, **over):
    file = tmp_path / "export.json"
    file.write_text(json.dumps(bundle), encoding="utf-8")
    return SimpleNamespace(**{"bundle": str(file), "doc": "rapport-x", "gold": str(tmp_path / "gold"),
                              "json_path": str(tmp_path / "score.json"), "db": None, **over})


def _export_gold(tmp_path):
    folder = _gold_root(tmp_path / "gold") / "rapport-x" / "gold.json"
    gold = json.loads(folder.read_text(encoding="utf-8"))
    gold["entities"].append({"type": "threat_actor", "value": "Glass Heron"})
    gold["relations"] = [{"source": "Glass Heron", "type": "uses", "target": "WellMess"}]
    gold["layers"] += ["iocs", "techniques"]
    gold["iocs"] = [{"type": "ipv4", "value": "198.51.100.7"}]
    gold["techniques"] = [{"id": "T1059", "kind": "explicit"}, {"id": "T1105", "kind": "explicit"}]
    folder.write_text(json.dumps(gold), encoding="utf-8")


def test_the_exported_bundle_is_scored_before_and_after_the_review(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)      # no store is needed
    monkeypatch.setattr("evaluation.__main__._canonical_fn", lambda: (lambda tid: tid, None))   # nor the ATT&CK data
    _export_gold(tmp_path)
    scores = []
    for wrong in (True, False):
        review_effort.cmd(_bundle_args(tmp_path, _export(wrong=wrong)))
        scores.append(json.loads((tmp_path / "score.json").read_text(encoding="utf-8")))
    before, after = (s["score"] for s in scores)
    assert (before["entities"]["malware"]["tp"], before["entities"]["malware"]["fp"]) == (1, 1)
    assert after["entities"]["malware"]["fp"] == 0
    assert after["relations"]["stated"]["strict"]["tp"] == 1
    assert after["iocs"]["tp"] == 1
    assert (after["techniques"]["tp"], after["techniques"]["fn"]) == (1, 1)
    gold = tmp_path / "gold" / "rapport-x" / "gold.json"
    assert {s["gold_sha256"] for s in scores} == {review_effort.inhouse.gold_sha256(gold)}
    assert scores[0]["bundle_sha256"] != scores[1]["bundle_sha256"]
    assert "entités malware" in capsys.readouterr().out


def test_a_bundle_that_cannot_be_scored_stops_the_command(tmp_path):
    _export_gold(tmp_path)
    with pytest.raises(SystemExit, match="aucun rapport annoté"):
        review_effort.cmd(_bundle_args(tmp_path, _export(), doc="autre-rapport"))
    with pytest.raises(SystemExit, match="bundle illisible"):
        review_effort.cmd(_bundle_args(tmp_path, _export(target="malware--00000000-0000-4000-8000-00000000dead")))
    for stamps in ({"verdict": "unverified"}, {"mode": "reviewed_only"}):
        with pytest.raises(SystemExit, match="mode all"):
            review_effort.cmd(_bundle_args(tmp_path, _export(**stamps)))
    with pytest.raises(SystemExit, match="retirer"):
        review_effort.cmd(_bundle_args(tmp_path, _export(), db="postgresql://unused"))
    with pytest.raises(SystemExit, match="vont ensemble"):
        review_effort.cmd(_bundle_args(tmp_path, _export(), doc=None))


def test_a_file_named_source_matches_no_report(tmp_path):
    index = review_effort.load_gold_index(_gold_root(tmp_path))
    assert review_effort.match_gold(index, "source.pdf") is None


def _patched(db, job_id, row_id, at, *, rel=False):
    """The audit row of one PATCH, `at` seconds after the start."""
    kind = "relationships/{rel_id}" if rel else "entities/{entity_id}"
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO audit_events (at, auth, method, route, target, status, outcome) VALUES (?,?,?,?,?,?,?)",
            (_ts(at), "session", "PATCH", "/api/jobs/{job_id}/" + kind,
             json.dumps({"job_id": job_id, "rel_id" if rel else "entity_id": row_id}), 200, "ok"))
        conn.commit()


def test_order_corrections_cards_and_additions(temp_db):
    job = _job(temp_db)
    mal = _entity(temp_db, job, value="A", etype="malware")
    tool = _entity(temp_db, job, value="B", etype="tool")
    for i in range(3):
        _entity(temp_db, job, value=f"d{i}.example", etype="domain")
    auto = _entity(temp_db, job, value="C", etype="tool", accepted=1, origin=decisions.AUTO_POLICY)
    rel = _rel(temp_db, job)
    seen_only = _entity(temp_db, job, value="D", etype="tool", accepted=1, origin=decisions.AUTO_POLICY)
    cited = _entity(temp_db, job, value="E", etype="tool", source="manual", accepted=1, origin=decisions.LEGACY)
    _entity(temp_db, job, value="F", etype="tool", source="manual", accepted=1, origin=decisions.LEGACY)
    with temp_db.get_conn() as conn:
        conn.execute("UPDATE entities SET mentions_json=? WHERE id=?",
                     (json.dumps([{"start": 0, "end": 1, "sentence": "E.", "mapped": True}]), cited))
        conn.commit()

    # refused, then accepted after all: the page sends each through PATCH, which is not an edit
    _decide(temp_db, "entity", "id=?", (mal,), accepted=False, origin=decisions.HUMAN, at=_ts(0))
    _patched(temp_db, job, mal, 0.1)
    _decide(temp_db, "relationship", "id=?", (rel,), accepted=False, origin=decisions.HUMAN, at=_ts(10))
    _patched(temp_db, job, rel, 10.1, rel=True)
    _decide(temp_db, "entity", "job_id=? AND entity_type='domain'", (job,),
            accepted=True, origin=decisions.HUMAN_BULK, at=_ts(20))
    _decide(temp_db, "entity", "id=?", (mal,), accepted=True, origin=decisions.HUMAN, at=_ts(30))
    _patched(temp_db, job, mal, 30.1)
    # a pending row edited twice, and an automatic one whose correction confirms it (edit_confirms)
    _patched(temp_db, job, tool, 40)
    _patched(temp_db, job, tool, 50)
    _decide(temp_db, "entity", "id=?", (auto,), accepted=True, origin=decisions.HUMAN_BULK, at=_ts(60))
    _patched(temp_db, job, auto, 60.1)
    # a merge is an operation, not a decision on a card
    with temp_db.get_conn() as conn:
        conn.execute("INSERT INTO review_decisions (job_id, target_kind, target_id, previous, accepted, origin, "
                     "created_at) VALUES (?,?,?,NULL,NULL,?,?)",
                     (job, "entity_merge", "gone", decisions.HUMAN, _ts(70)))
        conn.commit()

    report = review_effort.build_report(temp_db.get_conn())
    r = report["jobs"][0]
    assert [(o["n"], o["a_s"], o["action"], o["lot"], o["decisions"], o["types"]) for o in r["ordre"]] == [
        (1, 0.0, "refus", False, 1, {"malware": 1}), (2, 10.0, "refus", False, 1, {"uses": 1}),
        (3, 20.0, "accept", True, 3, {"domain": 3}), (4, 30.0, "accept", False, 1, {"malware": 1}),
        (5, 60.0, "accept", True, 1, {"tool": 1}), (6, 70.0, "fusion", False, 1, {"ligne supprimée": 1})]
    assert r["operations"] == 6 and r["human"] == 8
    assert (r["accept"], r["refus"], r["reset"]) == (5, 2, 0)       # the merge is no reset
    assert r["corrections_par_type"] == {
        "entity": {"malware": {"refus": 1, "inversees": 1, "modifications": 0},
                   "tool": {"refus": 0, "inversees": 0, "modifications": 3}},
        "relationship": {"uses": {"refus": 1, "inversees": 0, "modifications": 0}}}
    assert r["modifications"] == 3
    # nobody can say whether `seen_only` was read: the number of cards read is not known
    assert seen_only and r["fiches"] == {"total": 10, "decidees_une_a_une": 2, "decidees_en_lot_seulement": 4,
                                         "examinees": None}
    assert r["ajouts"] == {"entites_avec_passage": 1, "entites_sans_passage": 1}
    assert r["corrections_repetees"] == 3       # malware decided twice, tool edited twice, C confirmed and edited
    text = review_effort.format_table(report)
    assert "examinées : non mesurable" in text and "relation uses : 1 refus" in text
    assert "d0.example" not in json.dumps(report)      # no value of the report leaves in the detail


def test_edits_are_unknown_without_the_audit_table(temp_db):
    job = _job(temp_db)
    e = _entity(temp_db, job)
    _decide(temp_db, "entity", "id=?", (e,), accepted=False, origin=decisions.HUMAN, at=_ts(0))
    with temp_db.get_conn() as conn:
        conn.execute("DROP TABLE audit_events")
        conn.commit()
    r = review_effort.build_report(temp_db.get_conn())["jobs"][0]
    assert r["modifications"] is None
    assert r["corrections_par_type"]["entity"]["malware"]["refus"] == 1


def test_report_sans_decision_ni_gold(temp_db, tmp_path):
    _gold_root(tmp_path)                          # doc "rapport-x", ne correspond pas au job
    _job(temp_db, job_id="job-vide", filename="inconnu.txt")
    report = review_effort.build_report(temp_db.get_conn(), gold_root=tmp_path, pause_threshold=300)
    r = report["jobs"][0]
    assert r["decisions"] == 0 and r["span_s"] == 0.0 and r["part_lot"] is None
    assert r["gold"] is None and "entities" not in r and "relations" not in r
    assert r["ajouts_manuels_source"] == "audit_events"   # la table existe, vide
    assert r["modifications"] == 0
    assert report["totals"]["jobs_avec_gold"] == 0
    assert "entities_apres_revue" not in report["totals"]


def test_gold_prefix_match(tmp_path):
    root = _gold_root(tmp_path, doc_id="industroyer2-eset-2022")
    index = review_effort.load_gold_index(root)
    doc = review_effort.match_gold(index, "Industroyer2.txt")
    assert doc is not None and doc.doc_id == "industroyer2-eset-2022"
    assert review_effort.match_gold(index, "autre.txt") is None
    assert review_effort.load_gold_index(None) == {}
    assert review_effort.load_gold_index("/n-existe-pas") == {}


def test_missing_journal_raises(temp_db):
    with temp_db.get_conn() as conn:
        conn.execute("DROP TABLE review_decisions")
        conn.commit()
    with pytest.raises(RuntimeError, match="review_decisions"):
        review_effort.build_report(temp_db.get_conn())


def test_cmd_end_to_end(temp_db, tmp_path, monkeypatch):
    _gold_root(tmp_path)
    job = _job(temp_db)
    e1 = _entity(temp_db, job, value="WellMess", etype="malware")
    _decide(temp_db, "entity", "id=?", (e1,), accepted=True, origin=decisions.HUMAN, at=_ts(0))
    _decide(temp_db, "entity", "id=?", (e1,), accepted=False, origin=decisions.HUMAN, at=_ts(90))
    monkeypatch.setattr(review_effort, "connect", lambda url: temp_db.get_conn())
    out_json = tmp_path / "report.json"
    out_md = tmp_path / "report.md"
    args = SimpleNamespace(db="postgresql://unused", gold=str(tmp_path), pause_threshold=300.0,
                           job=None, json_path=str(out_json), markdown=str(out_md))
    review_effort.cmd(args)
    temp_db.reset_connections()                  # cmd a fermé la connexion empruntée
    data = json.loads(out_json.read_text(encoding="utf-8"))
    assert data["jobs"][0]["accept"] == 1 and data["jobs"][0]["refus"] == 1
    assert data["jobs"][0]["gold"] == "rapport-x"
    assert out_md.read_text(encoding="utf-8").startswith("| rapport | job |")
