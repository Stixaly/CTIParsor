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
