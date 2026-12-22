"""#1402 — tests ROUGES : l'action par type doit porter exactement sur le périmètre annoncé.

Constat (lecture de code, branche feat/1402-type-action-beyond-5000, BASE b82baf4a) :

- GET /api/jobs/{id}/entities est coiffé à LIST_CAP = 5000 lignes, avec le header
  `X-Truncated: true` quand des lignes restent (api/routes/entities.py L121, L124-137) ;
  idem pour /relationships (api/routes/relationships.py L222, L225-238).
- Le rail latéral compte les entités REÇUES (frontend/src/components/review/TypeRail.tsx
  L22-38) : son bouton annonce au plus 5 000 lignes. L'action par type du frontend
  (frontend/src/pages/Review.tsx L695-706) envoie seulement le type et le scope.
- Le serveur applique la décision à TOUTES les lignes éligibles de ce type, sans
  plafond ni vérification du périmètre annoncé (api/routes/entities.py L332
  `@router.post("/bulk")`, L370-385 : `decisions.record(conn, "entity",
  "job_id=? AND entity_type=? ...")` — un seul UPDATE sur toute la table).

Donc avec 5 001 domaines en attente, le bouton annonce « 5 000 » mais le serveur
modifie 5 001 lignes. Les tests ci-dessous échouent sur le code actuel : c'est la
preuve du bug. Comportement exigé par l'issue : l'action doit porter exactement
sur le périmètre annoncé — soit l'API refuse explicitement l'action quand la liste
est tronquée, soit elle applique exactement les identifiants annoncés (pagination
stable). À l'inverse, le /bulk des relations est déjà borné aux ids envoyés
(api/routes/relationships.py L311-345, `id IN (...)` + `_BULK_MAX`).
"""

from __future__ import annotations

import threading

import pytest

LIST_CAP = 5000     # api/routes/entities.py L121 — le plafond de la liste


def _add_job(db, job_id: str) -> None:
    ts = db.now_iso()
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO jobs (id, original_filename, status, created_at, updated_at) "
            "VALUES (?, ?, 'for_review', ?, ?)",
            (job_id, f"{job_id}.pdf", ts, ts),
        )
        conn.commit()


def _add_pending_domains(db, job_id: str, count: int, prefix: str = "e") -> list[str]:
    """`count` domaines en attente (accepted NULL), ids {prefix}-00000… dans l'ordre de la liste
    (ORDER BY entity_type, value, id : les valeurs zero-padded trient comme les ids)."""
    rows = [(f"{prefix}-{i:05d}", job_id, f"evil{i:05d}.example", "domain") for i in range(count)]
    with db.get_conn() as conn:
        conn.executemany("INSERT INTO entities (id, job_id, value, entity_type) VALUES (?,?,?,?)", rows)
        conn.commit()
    return [r[0] for r in rows]


def _url(job: str, suffix: str = "") -> str:
    return f"/api/jobs/{job}/entities{suffix}"


def _announced(client, job: str) -> tuple[list[str], bool]:
    """Ce que l'analyste voit : les ids du type "domain" dans la liste coiffée, et si elle est tronquée."""
    resp = client.get(_url(job))
    assert resp.status_code == 200, resp.text
    truncated = resp.headers.get("X-Truncated") == "true"
    ids = [e["id"] for e in resp.json() if e["entity_type"] == "domain"]
    return ids, truncated


def _accepted_ids(db, job: str) -> set[str]:
    with db.get_conn() as conn:
        rows = conn.execute("SELECT id FROM entities WHERE job_id=? AND accepted=1", (job,)).fetchall()
    return {r["id"] for r in rows}


def _journal_count(db, job: str) -> int:
    with db.get_conn() as conn:
        row = conn.execute("SELECT count(*) AS n FROM review_decisions WHERE job_id=?", (job,)).fetchone()
    return row["n"]


# ── 4 999 / 5 000 / 5 001 entités en attente : périmètre annoncé vs périmètre écrit ──


@pytest.mark.parametrize("count", [LIST_CAP - 1, LIST_CAP, LIST_CAP + 1])
def test_bulk_action_applies_exactly_to_the_announced_perimeter(temp_db, temp_db_client, count):
    job = "j1"
    _add_job(temp_db, job)
    all_ids = _add_pending_domains(temp_db, job, count)

    announced, truncated = _announced(temp_db_client, job)
    # Borne de lecture (#1233) : la liste envoyée est bien coiffée, le header le dit.
    assert len(announced) == min(count, LIST_CAP)
    assert truncated == (count > LIST_CAP)

    resp = temp_db_client.post(_url(job, "/bulk"),
                               json={"entity_type": "domain", "action": "accept", "scope": "pending"})
    accepted = _accepted_ids(temp_db, job)

    if truncated:
        # Liste incomplète annoncée : l'action par type est ambiguë. Comportement exigé :
        # refus explicite (rien n'est écrit) OU application exacte du périmètre annoncé.
        if resp.status_code != 200:
            assert resp.status_code in (400, 409), resp.text
            assert accepted == set(), "un refus explicite ne doit rien modifier"
        else:
            assert set(announced) == accepted, (
                "le serveur a modifié des lignes jamais annoncées "
                f"({len(accepted - set(announced))} lignes au-delà du périmètre annoncé)"
            )
            assert resp.json()["updated"] == len(announced)
    else:
        # Liste complète : le périmètre annoncé est tout le type, l'action porte sur tout.
        assert resp.status_code == 200, resp.text
        assert accepted == set(all_ids)
        assert resp.json()["updated"] == count
    # Chaque ligne écrite a exactement une entrée de journal (décision journalisée une fois).
    assert _journal_count(temp_db, job) == len(accepted)


# ── décision concurrente entre la lecture et l'action par type ──────────────────


def test_a_racing_decision_cannot_grow_the_action_beyond_the_announced_perimeter(temp_db, temp_db_client):
    job = "j1"
    _add_job(temp_db, job)
    all_ids = _add_pending_domains(temp_db, job, LIST_CAP + 1)

    announced, truncated = _announced(temp_db_client, job)
    assert truncated and len(announced) == LIST_CAP
    never_announced = set(all_ids) - set(announced)
    assert len(never_announced) == 1

    # Une décision concurrente tombe entre la lecture de la liste et le clic :
    # un analyste accepte une carte annoncée, hors action par type.
    victim = announced[0]
    single = temp_db_client.patch(_url(job, f"/{victim}"), json={"accepted": True})
    assert single.status_code == 200, single.text

    resp = temp_db_client.post(_url(job, "/bulk"),
                               json={"entity_type": "domain", "action": "accept", "scope": "pending"})
    accepted = _accepted_ids(temp_db, job)

    if resp.status_code != 200:
        # Refus explicite de l'action ambiguë : seule la décision concurrente est écrite.
        assert resp.status_code in (400, 409), resp.text
        assert accepted == {victim}
    else:
        # Sinon le périmètre n'a pas le droit de changer avant l'écriture : aucune ligne
        # jamais annoncée (la 5 001e) ne peut être modifiée par l'action par type.
        assert not (never_announced & accepted), (
            "l'action par type a modifié une ligne que la liste tronquée n'a jamais annoncée"
        )
        assert accepted - {victim} == set(announced[1:])
    assert _journal_count(temp_db, job) == len(accepted)


def test_two_simultaneous_bulk_actions_keep_rows_and_journal_in_agreement(temp_db, temp_db_client):
    """Deux actions par type simultanées (accept-pending vs reject-all) : quoi qu'il arrive,
    chaque ligne modifiée a exactement une entrée de journal — pas de double écriture."""
    job = "j1"
    _add_job(temp_db, job)
    _add_pending_domains(temp_db, job, 10)

    results: dict[str, object] = {}

    def run(name: str, action: str, scope: str) -> None:
        results[name] = temp_db_client.post(
            _url(job, "/bulk"), json={"entity_type": "domain", "action": action, "scope": scope})

    t1 = threading.Thread(target=run, args=("accept", "accept", "pending"))
    t2 = threading.Thread(target=run, args=("reject", "reject", "all"))
    t1.start()
    t2.start()
    t1.join()
    t2.join()

    assert results["accept"].status_code == 200 and results["reject"].status_code == 200
    updated_total = results["accept"].json()["updated"] + results["reject"].json()["updated"]
    # "reject all" (scope "all") a toujours le dernier mot ; selon l'ordre réel des deux
    # écritures serialisées par le verrou, "accept pending" a modifié 10 ou 0 lignes.
    assert updated_total in (10, 20)
    assert _journal_count(temp_db, job) == updated_total
    with temp_db.get_conn() as conn:
        states = {r["accepted"] for r in conn.execute(
            "SELECT accepted FROM entities WHERE job_id=?", (job,)).fetchall()}
    assert states == {False}


# ── cas lecteur (403) ────────────────────────────────────────────────────────────


def test_a_reader_can_list_but_gets_403_on_the_type_action(auth_client, make_user, sign_in, temp_db):
    job = "j1"
    _add_job(temp_db, job)
    _add_pending_domains(temp_db, job, 3)

    headers = sign_in(make_user("reader"))
    listed = auth_client.get(_url(job), headers=headers)
    assert listed.status_code == 200 and len(listed.json()) == 3

    resp = auth_client.post(_url(job, "/bulk"),
                            json={"entity_type": "domain", "action": "accept", "scope": "pending"},
                            headers=headers)
    assert resp.status_code == 403
    assert _accepted_ids(temp_db, job) == set(), "un lecteur ne doit modifier aucune ligne"


# ── le refus 409 porte le total serveur exact, n'écrit rien, et est audité ──


def _row_count(db, job: str) -> int:
    with db.get_conn() as conn:
        return int(conn.execute("SELECT count(*) AS n FROM entities WHERE job_id=?", (job,)).fetchone()["n"])


def test_truncated_bulk_refusal_carries_total_writes_nothing_and_is_audited(temp_db, temp_db_client):
    job = "j1"
    _add_job(temp_db, job)
    _add_pending_domains(temp_db, job, LIST_CAP + 1)
    rows_before = _row_count(temp_db, job)
    journal_before = _journal_count(temp_db, job)

    resp = temp_db_client.post(_url(job, "/bulk"),
                               json={"entity_type": "domain", "action": "accept", "scope": "pending"})

    assert resp.status_code == 409, resp.text
    detail = resp.json()["detail"]
    assert detail["total"] == LIST_CAP + 1, "le 409 porte le total serveur exact"
    assert detail["cap"] == LIST_CAP
    assert detail["eligible"] == LIST_CAP + 1

    # Zéro ligne écrite : ni décision, ni journal.
    assert _row_count(temp_db, job) == rows_before
    assert _accepted_ids(temp_db, job) == set()
    assert _journal_count(temp_db, job) == journal_before

    # Le refus est tracé dans l'audit (audit_events, outcome "refused").
    with temp_db.get_conn() as conn:
        rows = conn.execute(
            "SELECT method, route, status, outcome FROM audit_events "
            "WHERE route=? AND method='POST' ORDER BY id",
            ("/api/jobs/{job_id}/entities/bulk",),
        ).fetchall()
    assert any(r["status"] == 409 and r["outcome"] == "refused" for r in rows), \
        f"le refus doit apparaître dans audit_events, vu : {[dict(r) for r in rows]}"


def test_bulk_on_a_small_type_is_still_refused_when_the_list_is_truncated(temp_db, temp_db_client):
    """5 001 entités au total mais seulement 3 du type visé : la liste est tronquée, le
    périmètre annoncé est incomplet — l'action par type est refusée quand même (409, rien
    d'écrit), avec le total serveur et le éligible du scope dans le détail."""
    job = "j1"
    _add_job(temp_db, job)
    _add_pending_domains(temp_db, job, LIST_CAP - 2)          # 4 998 domaines
    with temp_db.get_conn() as conn:
        conn.executemany(
            "INSERT INTO entities (id, job_id, value, entity_type) VALUES (?,?,?,?)",
            [(f"v-{i:05d}", job, f"10.0.{i // 256}.{i % 256}", "ipv4") for i in range(3)],
        )
        conn.commit()

    resp = temp_db_client.post(_url(job, "/bulk"),
                               json={"entity_type": "ipv4", "action": "accept", "scope": "pending"})
    assert resp.status_code == 409, resp.text
    detail = resp.json()["detail"]
    assert detail["total"] == LIST_CAP + 1
    assert detail["eligible"] == 3
    assert _accepted_ids(temp_db, job) == set()
    assert _journal_count(temp_db, job) == 0


def test_accept_pending_is_refused_while_the_list_is_truncated_but_works_at_the_cap(
        temp_db, temp_db_client):
    job = "j1"
    _add_job(temp_db, job)
    _add_pending_domains(temp_db, job, LIST_CAP + 1)

    resp = temp_db_client.post(_url(job, "/accept-pending"))
    assert resp.status_code == 409, resp.text
    assert resp.json()["detail"]["total"] == LIST_CAP + 1
    assert _accepted_ids(temp_db, job) == set(), "le refus ne doit rien écrire"
    assert _journal_count(temp_db, job) == 0

    # À exactement LIST_CAP la liste n'est pas tronquée : l'accept-pending global s'applique.
    job2 = "j2"
    _add_job(temp_db, job2)
    _add_pending_domains(temp_db, job2, LIST_CAP, prefix="f")
    resp2 = temp_db_client.post(_url(job2, "/accept-pending"))
    assert resp2.status_code == 200, resp2.text
    assert resp2.json()["accepted"] == LIST_CAP
    assert len(_accepted_ids(temp_db, job2)) == LIST_CAP
