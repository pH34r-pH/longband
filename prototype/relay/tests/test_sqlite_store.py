import sqlite3
import pytest

from longband_relay.sqlite_store import SqliteRelay


def test_ciphertext_survives_close_and_reopen(tmp_path):
    path = tmp_path / "longband.db"
    relay = SqliteRelay(path)
    first = relay.append("alpha", b"opaque-mls-a")
    relay.append("alpha", b"opaque-mls-b", (first.sequence,))
    relay.close()

    reopened = SqliteRelay(path)
    objects = reopened.read("alpha")
    assert [o.payload for o in objects] == [b"opaque-mls-a", b"opaque-mls-b"]
    assert objects[1].references == (objects[0].sequence,)
    reopened.close()


def test_schema_has_no_plaintext_or_key_columns(tmp_path):
    path = tmp_path / "longband.db"
    relay = SqliteRelay(path)
    relay.append("alpha", b"ciphertext")
    relay.close()

    db = sqlite3.connect(path)
    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"relay_objects", "relay_references"} <= tables
    columns = {
        row[1].lower()
        for table in ("relay_objects", "relay_references")
        for row in db.execute(f"PRAGMA table_info({table})")
    }
    forbidden = {"plaintext", "decryption_key", "private_key", "group_secret", "exporter_secret"}
    assert columns.isdisjoint(forbidden)


def test_invalid_reference_rolls_back_object_insert(tmp_path):
    relay = SqliteRelay(tmp_path / "longband.db")
    with pytest.raises(ValueError):
        relay.append("alpha", b"ciphertext", (999,))
    assert relay.read("alpha") == ()
    relay.close()


def test_sqlite_store_can_be_used_from_another_thread(tmp_path):
    import concurrent.futures

    store = SqliteRelay(tmp_path / "relay.db")
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            obj = pool.submit(store.append, "alpha", b"from-worker", ()).result()
            rows = pool.submit(store.read, "alpha", 0).result()
        assert rows == (obj,)
    finally:
        store.close()

def test_sqlite_topic_discovery_uses_routing_metadata_only(tmp_path):
    relay = SqliteRelay(tmp_path / "relay.db")
    relay.append("alpha", b"opaque-a")
    relay.append("beta", b"opaque-b")
    latest = relay.append("alpha", b"opaque-c")
    topics = relay.topics()
    assert [t.topic for t in topics] == ["alpha", "beta"]
    assert topics[0].object_count == 2
    assert topics[0].latest_sequence == latest.sequence
    assert topics[0].last_activity_ns == latest.received_ns
    relay.close()


def test_stores_reject_duplicate_and_non_integer_references_consistently(tmp_path):
    from longband_relay import OpaqueRelay

    stores = [OpaqueRelay(), SqliteRelay(tmp_path / "parity.db")]
    try:
        for relay in stores:
            first = relay.append("alpha", b"seed")
            assert first.sequence == 1
            for bad_refs in ((1, 1), (True,), (1.0,), (1.5,), ("1",), (0,), (-1,), (1 << 63,)):
                with pytest.raises(ValueError):
                    relay.append("alpha", b"rejected", bad_refs)
            assert relay.read("alpha") == (first,)
    finally:
        stores[1].close()
