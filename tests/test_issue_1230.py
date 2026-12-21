"""#1230 — a failed `thread.start()` must not leave a rebuild `running` forever.

`_kick_locked` claims a pending rebuild (row → `running`, worker_id ours) and
then starts its thread unprotected.  If `thread.start()` raises (thread limit,
`RuntimeError: can't start new thread`), the row stayed `running`:
`heartbeat_rebuilds` refreshed it forever, so `requeue_orphan_rebuilds` never
took it back, and the handle in `_rebuild_handles` was never removed.

The fix: on a failed start, the handle is popped and the row is put back to
`pending` (conditioned on still being the claim's owner), so the next `kick()`
reclaims it.
"""
from __future__ import annotations

import threading
import time

import pytest

import api.queue_loop as queue_loop
from api.db import get_conn, now_iso


@pytest.fixture()
def db(temp_db):
    return temp_db


def _job(job_id: str) -> None:
    ts = now_iso()
    conn = get_conn()
    conn.execute("INSERT INTO jobs (id, original_filename, status, created_at, updated_at) "
                 "VALUES (?,?,?,?,?)", (job_id, f"{job_id}.txt", "for_review", ts, ts))
    conn.commit()


def _pending_rebuild(job_id: str) -> None:
    conn = get_conn()
    conn.execute("INSERT INTO rebuild_jobs (job_id, requested_revision, status, attempts, created_at, quick) "
                 "VALUES (?, 1, 'pending', 0, ?, 1)", (job_id, now_iso()))
    conn.commit()


def _rebuild_row(job_id: str) -> dict:
    return dict(get_conn().execute(
        "SELECT status, worker_id, attempts, result FROM rebuild_jobs WHERE job_id=?", (job_id,)).fetchone())


def test_a_failed_thread_start_gives_the_rebuild_row_back_issue_1230(db, monkeypatch: pytest.MonkeyPatch):
    """thread.start() patched to raise: the rebuild row must not stay `running`,
    the handle must be gone, and a following kick() (start working again) must
    reclaim the row and run the rebuild to `done`."""
    _job("j1")
    _pending_rebuild("j1")

    loop = queue_loop.WorkerLoop(max_concurrent=1, worker_id="w-1230", spawn=lambda *a: None)

    def fake_rebuild(job_id, rev, quick, mode, *, worker_id="w-1230", **kw):
        # The real run_rebuild (claim check, events, settle), with only the build replaced.
        return queue_loop.run_rebuild(job_id, rev, quick, mode, worker_id=worker_id,
                                      runner=lambda j, quick, mode: "published")

    loop._rebuild_runner = fake_rebuild

    real_start = threading.Thread.start
    started_threads: list[str] = []

    def boom(self):
        started_threads.append(self.name)
        raise RuntimeError("can't start new thread")

    monkeypatch.setattr(threading.Thread, "start", boom)
    raised: Exception | None = None
    try:
        loop.kick()
    except RuntimeError as exc:            # BASE: the exception escapes _kick_locked
        raised = exc

    row = _rebuild_row("j1")
    assert row["status"] == "pending", f"the row stayed {row['status']!r}: heartbeat_rebuilds would refresh it forever"
    assert row["worker_id"] is None
    assert loop.running_rebuild_ids == [], "the handle was not removed"
    assert raised is None, "the failed thread.start() must be handled inside kick()"

    # A following kick() reclaims the row and runs the rebuild for real.
    monkeypatch.setattr(threading.Thread, "start", real_start)
    assert loop.kick() == 1
    assert _rebuild_row("j1")["status"] == "running"

    deadline = time.monotonic() + 10
    while loop.running_rebuild_ids and time.monotonic() < deadline:
        time.sleep(0.05)
    assert loop.running_rebuild_ids == []
    row = _rebuild_row("j1")
    assert row["status"] == "done"
    assert row["result"] == "published"


def test_heartbeat_rebuilds_does_not_resurrect_a_row_whose_thread_never_started_issue_1230(db, monkeypatch):
    """After the failed start, the row is `pending` again, so the lease-based
    `requeue_orphan_rebuilds` is not even needed and `heartbeat_rebuilds` no
    longer matches it: the row cannot be refreshed forever."""
    _job("j1")
    _pending_rebuild("j1")

    loop = queue_loop.WorkerLoop(max_concurrent=1, worker_id="w-1230b", spawn=lambda *a: None)

    def boom(self):
        raise RuntimeError("can't start new thread")

    monkeypatch.setattr(threading.Thread, "start", boom)
    try:
        loop.kick()
    except RuntimeError:
        pass

    assert queue_loop.heartbeat_rebuilds("w-1230b") == 0
    assert _rebuild_row("j1")["status"] == "pending"


def test_loop_heartbeat_stamps_only_rebuilds_with_a_handle_issue_1230(db):
    """Defense in depth for #1230: the loop's heartbeat skips a `running` row it owns but
    has no handle for — e.g. a failed thread.start() whose give-back UPDATE also failed —
    so the row is left to its lease and requeue_orphan_rebuilds takes it back instead of the
    heartbeat refreshing it forever.  The module-level default (no only_job_ids) is unchanged:
    it still stamps every `running` row of the worker."""
    _job("j1")
    ts = now_iso()
    conn = get_conn()
    conn.execute(
        "INSERT INTO rebuild_jobs (job_id, requested_revision, status, worker_id, heartbeat_at, attempts, "
        "created_at, quick) VALUES ('j1', 1, 'running', 'w-1230c', ?, 0, ?, 1)", (ts, ts))
    conn.commit()

    loop = queue_loop.WorkerLoop(max_concurrent=1, worker_id="w-1230c", spawn=lambda *a: None)
    assert loop.running_rebuild_ids == []

    # The loop's heartbeat does not touch the handle-less running row.
    assert loop.heartbeat_if_due(now=time.monotonic()) is True
    assert get_conn().execute(
        "SELECT heartbeat_at FROM rebuild_jobs WHERE job_id='j1'").fetchone()[0] == ts
    assert _rebuild_row("j1")["status"] == "running"

    # Without only_job_ids, every running row of the worker is stamped, as before.
    assert queue_loop.heartbeat_rebuilds("w-1230c") == 1

    # Left unstamped by the loop, the row falls to its lease and requeue takes it back
    # (exclude_ids = the loop's running rebuilds, here empty).
    assert queue_loop.requeue_orphan_rebuilds(unconditional=True, exclude_ids=loop.running_rebuild_ids) == 1
    row = _rebuild_row("j1")
    assert row["status"] == "pending"
    assert row["worker_id"] is None


def test_a_failed_thread_construction_also_gives_the_rebuild_row_back_issue_1230(db, monkeypatch: pytest.MonkeyPatch):
    """The #1230 hole one statement earlier: `threading.Thread(...)` sits OUTSIDE the
    try around `start()` in _kick_locked.  If the constructor raises, the `None`
    handle stays in `_rebuild_handles` forever, the row stays `running`, and --
    a `None` handle still counts in `running_rebuild_ids` -- the heartbeat would
    stamp it forever, so requeue_orphan_rebuilds would never take it back."""
    _job("j1")
    _pending_rebuild("j1")

    loop = queue_loop.WorkerLoop(max_concurrent=1, worker_id="w-1230d", spawn=lambda *a: None)

    real_thread = threading.Thread

    class BoomThread(real_thread):
        def __init__(self, *args, **kwargs):
            if str(kwargs.get("name") or "").startswith("rebuild-"):
                raise RuntimeError("can't create new thread")
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(threading, "Thread", BoomThread)
    raised: Exception | None = None
    try:
        loop.kick()
    except RuntimeError as exc:
        raised = exc

    row = _rebuild_row("j1")
    assert raised is None, "the failed thread construction escaped kick()"
    assert row["status"] == "pending", f"the row stayed {row['status']!r}: it would be heartbeated forever"
    assert row["worker_id"] is None
    assert loop.running_rebuild_ids == [], "the None handle leaked in _rebuild_handles"


_OLD = "2000-01-01T00:00:00.000000+00:00"


def test_heartbeat_rebuilds_only_job_ids_empty_none_and_worker_mismatch_issue_1230(db):
    """Module-level semantics of `only_job_ids`: None keeps the historical default
    (every `running` row of the worker); an EMPTY list stamps NOTHING -- it must not
    fall back to "all running rows", or a loop with no handle would refresh a
    handle-less row forever (#1230); a listed id owned by ANOTHER worker is not
    stamped; unlisted rows of this worker are not stamped either."""
    _job("j1")
    _job("j2")
    _job("j3")
    conn = get_conn()
    for jid, worker in (("j1", "w-1230e"), ("j2", "w-1230e"), ("j3", "w-other")):
        conn.execute(
            "INSERT INTO rebuild_jobs (job_id, requested_revision, status, worker_id, heartbeat_at, attempts, "
            "created_at, quick) VALUES (?, 1, 'running', ?, ?, 0, ?, 1)", (jid, worker, _OLD, _OLD))
    conn.commit()

    def hb(jid: str) -> str:
        return get_conn().execute(
            "SELECT heartbeat_at FROM rebuild_jobs WHERE job_id=?", (jid,)).fetchone()[0]

    # Empty list: nothing stamped, not even the worker's own running rows.
    assert queue_loop.heartbeat_rebuilds("w-1230e", only_job_ids=[]) == 0
    assert hb("j1") == _OLD and hb("j2") == _OLD

    # Any non-None iterable works, e.g. a generator.
    assert queue_loop.heartbeat_rebuilds("w-1230e", only_job_ids=(j for j in ["j1"])) == 1
    assert hb("j1") != _OLD and hb("j2") == _OLD and hb("j3") == _OLD

    conn.execute("UPDATE rebuild_jobs SET heartbeat_at=? WHERE job_id='j1'", (_OLD,))
    conn.commit()

    # A listed id owned by another worker is not stamped (worker_id=? guards).
    assert queue_loop.heartbeat_rebuilds("w-1230e", only_job_ids=["j1", "j3"]) == 1
    assert hb("j1") != _OLD and hb("j2") == _OLD and hb("j3") == _OLD
    assert queue_loop.heartbeat_rebuilds("w-other", only_job_ids=["j1"]) == 0
    assert hb("j1") != _OLD

    # None: the unchanged default stamps every running row of the worker only.
    conn.execute("UPDATE rebuild_jobs SET heartbeat_at=? WHERE job_id IN ('j1','j2')", (_OLD,))
    conn.commit()
    assert queue_loop.heartbeat_rebuilds("w-1230e") == 2
    assert hb("j1") != _OLD and hb("j2") != _OLD and hb("j3") == _OLD


# ── secrev-1230 : sondes hostiles (revue sécurité de la feature) ─────────────


def _running_rebuild(job_id: str, worker: str) -> None:
    conn = get_conn()
    conn.execute(
        "INSERT INTO rebuild_jobs (job_id, requested_revision, status, worker_id, heartbeat_at, attempts, "
        "created_at, quick) VALUES (?, 1, 'running', ?, ?, 0, ?, 1)",
        (job_id, worker, _OLD, _OLD),
    )
    conn.commit()


def _hb(job_id: str) -> str:
    return get_conn().execute(
        "SELECT heartbeat_at FROM rebuild_jobs WHERE job_id=?", (job_id,)).fetchone()[0]


def test_secrev_injection_shaped_ids_stay_bound_params_issue_1230(db, monkeypatch: pytest.MonkeyPatch):
    """Sonde injection SQL: les ids de `only_job_ids` n'entrent JAMAIS dans le texte
    SQL — le WHERE ne contient que des `?`, et les ids hostiles (quotes, `;`, DROP,
    commentaires, `%s`, `?`, saut de ligne) ne sont passés que comme paramètres bindés."""
    _job("j1")
    _job("j2")
    _running_rebuild("j1", "w-sec1")
    _running_rebuild("j2", "w-sec1")

    hostile = ["j1", "j2' OR '1'='1", "x'); DROP TABLE rebuild_jobs; --",
               'j1" OR 1=1 --', "%s", "?", "j1\nOR 1=1 --", "j1 UNION SELECT 1 --"]

    captured: list[tuple[str, tuple]] = []
    real_get_conn = queue_loop.get_conn

    class SpyConn:
        def __init__(self, inner):
            self._inner = inner

        def execute(self, sql, params=()):
            captured.append((sql, tuple(params)))
            return self._inner.execute(sql, params)

        def __getattr__(self, name):
            return getattr(self._inner, name)

    monkeypatch.setattr(queue_loop, "get_conn", lambda: SpyConn(real_get_conn()))

    assert queue_loop.heartbeat_rebuilds("w-sec1", only_job_ids=hostile) == 1

    update_sql, update_params = captured[-1]
    assert update_sql.count("?") == 1 + len(hostile)      # worker_id + un `?` par id
    sql_without_placeholders = update_sql.replace("?", "")
    for h in hostile:
        assert h not in sql_without_placeholders          # aucun id dans le texte SQL
    assert update_params == ("w-sec1", *hostile)           # ids uniquement en paramètres

    # Comportement: seul le vrai id listé est estampillé; la table est intacte.
    assert _hb("j1") != _OLD
    assert _hb("j2") == _OLD
    assert get_conn().execute("SELECT COUNT(*) FROM rebuild_jobs").fetchone()[0] == 2


def test_secrev_empty_iterables_stamp_nothing_issue_1230(db):
    """Sémantique liste vide: `only_job_ids` vide (liste, tuple, itérateur, générateur)
    estamplifie RIEN — jamais un repli sur « tous les running du worker », sinon une
    boucle sans handle refresherait indéfiniment une ligne sans thread (#1230)."""
    _job("j1")
    _running_rebuild("j1", "w-sec4")
    for empty in ([], (), iter(()), (x for x in [])):
        assert queue_loop.heartbeat_rebuilds("w-sec4", only_job_ids=empty) == 0
        assert _hb("j1") == _OLD


def test_secrev_hostile_id_types_issue_1230(db):
    """Types bizarres dans `only_job_ids` (None, int, bytes, float, dict): coercés en
    str et passés en paramètres — aucun ne matche, sauf le vrai id str."""
    _job("j1")
    _running_rebuild("j1", "w-sec5")
    n = queue_loop.heartbeat_rebuilds("w-sec5", only_job_ids=[None, 123, b"j1", 4.5, {"a": 1}, "j1"])
    assert n == 1
    assert _hb("j1") != _OLD


def test_secrev_large_list_param_alignment_issue_1230(db):
    """2000 ids fictifs puis le vrai id en DERNIER: rowcount == 1 prouve l'alignement
    des paramètres (worker_id d'abord, puis les ids dans l'ordre) et le bon nombre
    de placeholders."""
    _job("j1")
    _running_rebuild("j1", "w-sec6")
    ids = [f"nope-{i}" for i in range(2000)] + ["j1"]
    assert queue_loop.heartbeat_rebuilds("w-sec6", only_job_ids=ids) == 1
    assert _hb("j1") != _OLD


def test_secrev_over_placeholder_limit_fails_closed_issue_1230(db):
    """70 000 ids > 65 535 (limite du message Bind de PostgreSQL): l'appel ne lève PAS
    (la boucle survit), n'estamplifie RIEN, et l'appel normal suivant fonctionne."""
    _job("j1")
    _running_rebuild("j1", "w-sec7")
    big = [f"j{i}" for i in range(70000)]
    assert queue_loop.heartbeat_rebuilds("w-sec7", only_job_ids=big) == 0
    assert _hb("j1") == _OLD
    assert queue_loop.heartbeat_rebuilds("w-sec7", only_job_ids=["j1"]) == 1
    assert _hb("j1") != _OLD


def test_secrev_give_back_is_noop_when_another_worker_reclaimed_issue_1230(db, monkeypatch: pytest.MonkeyPatch):
    """Sonde condition worker_id=?/status='running': si la ligne a été requeue puis
    reclaimée par UN AUTRE worker entre le claim et le start raté, le give-back ne
    touche RIEN (rowcount 0 -> pas de notify) et la ligne reste 'running' chez l'autre."""
    _job("j1")
    _pending_rebuild("j1")

    loop = queue_loop.WorkerLoop(max_concurrent=1, worker_id="w-A", spawn=lambda *a: None)
    notified: list[int] = []
    monkeypatch.setattr(queue_loop, "notify_rebuild_queued", lambda conn: notified.append(1))

    def boom(self):
        # Entre le claim (ligne running/w-A) et le start, un autre loop prend la ligne.
        assert queue_loop.requeue_orphan_rebuilds(unconditional=True) == 1
        assert queue_loop.claim_next_rebuild("w-B") is not None
        notified.clear()                       # le requeue a notifié; on ne regarde que la suite
        raise RuntimeError("can't start new thread")

    monkeypatch.setattr(threading.Thread, "start", boom)
    loop.kick()                                # ne doit pas lever
    row = _rebuild_row("j1")
    assert row["status"] == "running"
    assert row["worker_id"] == "w-B"          # le give-back n'a pas écrasé le nouveau propriétaire
    assert notified == []                    # rowcount 0 -> pas de notify
    assert loop.running_rebuild_ids == []


def test_secrev_failed_start_logs_and_db_result_are_redacted_issue_1230(
        db, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture):
    """Sonde fuite d'info: l'exception du start raté est loguée via _safe_error (URL et
    mot de passe redactés, une seule ligne, tronquée) et écrite dans rebuild_jobs.result
    avec la même redaction — aucun secret ni saut de ligne forgé."""
    import api.db as db_mod
    secret_url = db_mod.DATABASE_URL or ""
    _job("j1")
    _pending_rebuild("j1")
    loop = queue_loop.WorkerLoop(max_concurrent=1, worker_id="w-sec8", spawn=lambda *a: None)

    def boom(self):
        raise RuntimeError(f"can't start new thread url={secret_url}\nforged second line password=ctitest")

    monkeypatch.setattr(threading.Thread, "start", boom)
    with caplog.at_level("ERROR"):
        loop.kick()

    assert any("Failed to start the rebuild thread" in r.getMessage() for r in caplog.records)
    for rec in caplog.records:
        msg = rec.getMessage()
        assert "\n" not in msg
        assert "ctitest" not in msg
        if secret_url:
            assert secret_url not in msg
        assert "forged second line" in msg      # le texte est conservé, échappé — pas supprimé

    result = _rebuild_row("j1")["result"]
    assert result is not None and "could not start the rebuild thread" in result
    assert "ctitest" not in result
    assert secret_url not in result
    assert "\n" not in result


def test_secrev_notify_payload_is_empty_issue_1230(db):
    """Sonde NOTIFY: le payload est la chaîne vide codée en dur — aucune donnée interne
    (job_id, worker_id, erreur) n'est diffusée sur le canal."""
    captured: list[tuple[str, tuple]] = []

    class SpyConn:
        def __init__(self, inner):
            self._inner = inner

        def execute(self, sql, params=()):
            captured.append((sql, tuple(params)))
            return self._inner.execute(sql, params)

        def __getattr__(self, name):
            return getattr(self._inner, name)

    queue_loop._notify(SpyConn(get_conn()), queue_loop.REBUILD_NOTIFY_CHANNEL)
    sql, params = captured[-1]
    assert sql == "SELECT pg_notify(?, '')"
    assert params == (queue_loop.REBUILD_NOTIFY_CHANNEL,)


def test_secrev_failed_start_give_back_does_not_notify_issue_1230(db, monkeypatch: pytest.MonkeyPatch):
    """Finding secrev-1230-A (DoS, état dégradé): le give-back remet la ligne en
    `pending` ET envoie `notify_rebuild_queued`. Or la ligne garde son `created_at`
    d'origine, donc au réveil par NOTIFY chaque boucle la reclaime aussitôt, le start
    échoue encore (ressources threads toujours épuisées), give-back + notify again —
    une boucle chaude claim/fail/give-back/notify (plus un réveil de TOUS les workers
    par notify à chaque cycle) tant que start() échoue, au lieu d'une reprise au
    prochain poll. Le give-back doit remettre la ligne en `pending` SANS notifier :
    le prochain poll (WORKER_POLL_S) ou le kick d'un rebuild terminé la reprend."""
    _job("j1")
    _pending_rebuild("j1")

    loop = queue_loop.WorkerLoop(max_concurrent=1, worker_id="w-sec10", spawn=lambda *a: None)
    notified: list[int] = []
    monkeypatch.setattr(queue_loop, "notify_rebuild_queued", lambda conn: notified.append(1))

    def boom(self):
        raise RuntimeError("can't start new thread")

    monkeypatch.setattr(threading.Thread, "start", boom)
    loop.kick()                                    # 1er échec
    assert _rebuild_row("j1")["status"] == "pending"
    assert loop.running_rebuild_ids == []
    assert notified == [], "le give-back a notifié: boucle chaude notify->kick->reclaim tant que start() échoue"

    loop.kick()                                    # 2e échec: toujours pas de notify
    assert _rebuild_row("j1")["status"] == "pending"
    assert notified == []
    assert loop.running_rebuild_ids == []


def test_secrev_concurrent_kicks_start_each_rebuild_once_issue_1230(db):
    """Sonde concurrence: 8 threads lancent kick() en parallèle sur 6 rebuilds — chaque
    rebuild ne démarre qu'une seule fois (pas de double thread), aucun handle ne fuit,
    aucune exception ne remonte à un appelant de kick()."""
    ids = [f"jc{i}" for i in range(6)]
    for j in ids:
        _job(j)
        _pending_rebuild(j)
    loop = queue_loop.WorkerLoop(max_concurrent=0, worker_id="w-sec9", spawn=lambda *a: None)
    runs: list[str] = []
    runs_lock = threading.Lock()

    def fake_runner(job_id, rev, quick, mode, *, worker_id, **kw):
        with runs_lock:
            runs.append(job_id)
        return "published"

    loop._rebuild_runner = fake_runner
    errors: list[BaseException] = []

    def hammer():
        try:
            loop.kick()
        except BaseException as exc:            # noqa: BLE001 — la sonde, pas le code
            errors.append(exc)

    threads = [threading.Thread(target=hammer) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    deadline = time.monotonic() + 10
    while loop.running_rebuild_ids and time.monotonic() < deadline:
        time.sleep(0.05)
    assert errors == []
    assert sorted(runs) == sorted(ids)         # chacun exactement une fois
    assert loop.running_rebuild_ids == []
