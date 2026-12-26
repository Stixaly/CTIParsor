"""The rate limits count in the database, for every API process (#1577)."""
import threading

import psycopg
import pytest

from api import db, rate_limit
from api.rate_limit import PostgresStorage


@pytest.fixture
def _clock(temp_db, monkeypatch):
    """The database clock, moved by adding to the list."""
    shift = [0]
    for name in ("incr", "_row"):
        real = getattr(PostgresStorage, name)

        def moved(self, *args, _real=real):
            monkeypatch.setattr(rate_limit, "_NOW", f"(extract(epoch FROM clock_timestamp()) + {shift[0]})")
            return _real(self, *args)

        monkeypatch.setattr(PostgresStorage, name, moved)
    return shift


def test_the_application_counts_in_the_database():
    assert isinstance(rate_limit.limiter._storage, PostgresStorage)


def test_two_processes_share_one_counter(temp_db):
    one, two = PostgresStorage(), PostgresStorage()
    assert [one.incr("k", 60), two.incr("k", 60), one.incr("k", 60, 3)] == [1, 2, 5]
    assert two.get("k") == 5 and two.get("other") == 0
    assert PostgresStorage().get("k") == 5                      # what a restarted process reads


def test_concurrent_requests_are_all_counted(temp_db):
    storage, seen = PostgresStorage(), []

    def count():
        try:
            seen.extend(storage.incr("k", 60) for _ in range(20))
        finally:
            db.reset_connections()

    threads = [threading.Thread(target=count) for _ in range(5)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(seen) == list(range(1, 101))


def test_a_window_that_is_over_starts_again_and_leaves_no_row(_clock):
    storage = PostgresStorage()
    storage.incr("k", 60)
    storage.incr("gone", 60)
    end = storage.get_expiry("k")
    _clock[0] = 30
    assert storage.incr("k", 60) == 2 and storage.get_expiry("k") == end      # a fixed window does not slide
    _clock[0] = 61
    assert storage.get("k") == 0 and storage.get_expiry("k") == 0
    assert storage.incr("k", 60) == 1
    assert [r[0] for r in db.get_conn().execute("SELECT key FROM rate_limits").fetchall()] == ["k"]


def test_without_the_database_the_process_counts_by_itself(temp_db, monkeypatch, caplog):
    storage = PostgresStorage()

    def down():
        raise psycopg.OperationalError("down")

    with monkeypatch.context() as patch:
        patch.setattr(db, "get_conn", down)
        assert [storage.incr("k", 60) for _ in range(3)] == [1, 2, 3]
        assert storage.get("k") == 3 and storage.get_expiry("k") > 0 and not storage.check()
        storage.clear("k")
        assert storage.get("k") == 0
    assert caplog.text.count("[rate-limit]") == 1
    assert storage.incr("k", 60) == 1 and storage.check()
    storage.reset()
    assert storage.get("k") == 0


def test_a_route_refuses_past_its_quota_whatever_the_process(temp_db_client, monkeypatch):
    from api.routes import search
    quota = int(search.SEARCH_RATE_LIMIT.split("/")[0])
    key = db.get_conn()
    assert temp_db_client.get("/api/search", params={"q": "abc"}).status_code == 200
    assert key.execute("UPDATE rate_limits SET hits = ?", (quota,)).rowcount == 1     # the other processes' requests
    assert temp_db_client.get("/api/search", params={"q": "abc"}).status_code == 429
