"""Public messageboard store, service and HTTP read/write contract (memory and SQLite backends)."""

from __future__ import annotations

import base64

import pytest
from fastapi.testclient import TestClient

from longband_relay import http as http_module
from longband_relay.public_board import (
    AUTO_HIDE_THRESHOLD,
    MemoryPublicBoard,
    PublicBoardService,
    SqlitePublicBoard,
    configured_public_board,
)

SECOND_NS = 10**9
ENVELOPE = {"visibility": "public-observable", "protected_relay": False}
ENV_KNOBS = (
    "LONGBAND_PUBLIC_RETENTION_DAYS",
    "LONGBAND_PUBLIC_RATE_WINDOW_SECONDS",
    "LONGBAND_PUBLIC_THREAD_RATE_LIMIT",
    "LONGBAND_PUBLIC_REPLY_RATE_LIMIT",
    "LONGBAND_PUBLIC_REPORT_RATE_LIMIT",
    "LONGBAND_PUBLIC_BOARD_BACKEND",
    "LONGBAND_PUBLIC_BOARD_SQLITE_PATH",
    "LONGBAND_RELAY_BACKEND",
    "LONGBAND_SQLITE_PATH",
)


class Clock:
    """Injected wall clock: timestamps move only when a test advances them."""

    def __init__(self, start_seconds: int = 1_800_000_000) -> None:
        self.now = start_seconds * SECOND_NS

    def __call__(self) -> int:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += int(seconds * SECOND_NS)


@pytest.fixture(autouse=True)
def isolated_env(monkeypatch):
    for name in ENV_KNOBS:
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(params=["memory", "sqlite"])
def board(request, tmp_path):
    store = MemoryPublicBoard() if request.param == "memory" else SqlitePublicBoard(tmp_path / "public-board.db")
    store.clock_ns = Clock()
    yield store
    store.close()


@pytest.fixture
def service(board):
    return PublicBoardService(board)


@pytest.fixture
def client(service, monkeypatch):
    monkeypatch.setattr(http_module, "public_board", service)
    return TestClient(http_module.app)


def seed_thread(board, title="Opening", body="Opening body", author=("ada", "human")) -> str:
    thread, _ = board.create_thread(title, body, author)
    board.clock_ns.advance(1)
    return thread.thread_id


def seed_reply(board, thread_id: str, body: str = "reply") -> int:
    sequence = board.reply(thread_id, body, ("bob", "agent"))[1].sequence
    board.clock_ns.advance(1)
    return sequence


# -- thread listing -----------------------------------------------------------------


def test_threads_list_newest_activity_first_with_visible_total(board, service):
    ids = [seed_thread(board, title=f"Thread {n}") for n in range(3)]
    page = service.list_threads()
    assert [item["thread_id"] for item in page["items"]] == ids[::-1]
    assert page["has_more"] is False
    assert page["next_cursor"] is None
    assert page["total_visible"] == 3


def test_threads_list_paginates_with_opaque_cursor(board, service):
    expected = [seed_thread(board, title=f"Thread {n}") for n in range(5)][::-1]
    seen, pages, cursor = [], [], None
    while True:
        page = service.list_threads(cursor=cursor, limit=2)
        pages.append(page)
        seen += [item["thread_id"] for item in page["items"]]
        if not page["has_more"]:
            break
        cursor = page["next_cursor"]
    assert seen == expected
    assert [len(page["items"]) for page in pages] == [2, 2, 1]
    assert pages[0]["next_cursor"] is not None
    assert pages[-1]["next_cursor"] is None
    assert all(page["total_visible"] == 5 for page in pages)


def test_reply_moves_thread_to_front_of_listing(board, service):
    first = seed_thread(board, title="old")
    seed_thread(board, title="newer")
    seed_reply(board, first)
    assert service.list_threads()["items"][0]["thread_id"] == first


@pytest.mark.parametrize(
    "cursor",
    [
        "%%%not-base64",
        base64.urlsafe_b64encode(b"no-separator").decode(),
        base64.urlsafe_b64encode(b"abc:pt_1").decode(),
        base64.urlsafe_b64encode(b"-5:pt_1").decode(),
    ],
)
def test_malformed_thread_cursor_is_rejected(service, cursor):
    with pytest.raises(ValueError):
        service.list_threads(cursor=cursor)


@pytest.mark.parametrize("params", [{"cursor": "%%%"}, {"limit": 0}, {"limit": 101}, {"limit": "many"}])
def test_thread_list_http_rejects_bad_paging_with_422(client, params):
    assert client.get("/public/threads", params=params).status_code == 422


# -- thread detail and reply pagination ----------------------------------------------


def test_thread_detail_paginates_messages_by_sequence(board, service):
    thread_id = seed_thread(board)
    for n in range(4):
        seed_reply(board, thread_id, body=f"reply {n}")
    first = service.get_thread(thread_id, cursor=0, limit=2)
    assert [item["position"] for item in first["items"]] == [0, 1]
    assert first["has_more"] is True
    second = service.get_thread(thread_id, cursor=first["next_cursor"], limit=2)
    assert [item["position"] for item in second["items"]] == [2, 3]
    third = service.get_thread(thread_id, cursor=second["next_cursor"], limit=2)
    assert [item["position"] for item in third["items"]] == [4]
    assert third["has_more"] is False
    assert third["next_cursor"] is None
    assert third["thread"]["reply_count"] == 4


def test_missing_thread_is_not_found(service, client):
    with pytest.raises(KeyError):
        service.get_thread("pt_missing")
    assert client.get("/public/threads/pt_missing").status_code == 404
    assert client.post("/public/threads/pt_missing/replies", json={"body": "hi"}).status_code == 404


@pytest.mark.parametrize("params", [{"cursor": -1}, {"limit": 0}, {"limit": 101}])
def test_thread_detail_http_rejects_bad_cursor_and_limit(client, params):
    assert client.get("/public/threads/pt_missing", params=params).status_code == 422


# -- chronological message stream ----------------------------------------------------


def test_message_stream_is_chronological_in_both_orders(board, service):
    seed_reply(board, seed_thread(board, title="one"))
    seed_reply(board, seed_thread(board, title="two"))
    ascending = [item["sequence"] for item in service.list_messages(order="asc")["items"]]
    assert ascending == sorted(ascending)
    descending = service.list_messages(order="desc")
    assert [item["sequence"] for item in descending["items"]] == ascending[::-1]
    assert descending["latest_sequence"] == ascending[-1]


def test_message_stream_honours_after_before_and_limit(board, service):
    thread_id = seed_thread(board)
    for n in range(4):
        seed_reply(board, thread_id, body=f"reply {n}")
    seqs = [item["sequence"] for item in service.list_messages(order="asc")["items"]]
    window = service.list_messages(after=seqs[0], before=seqs[3], order="asc")
    assert [item["sequence"] for item in window["items"]] == seqs[1:3]
    page = service.list_messages(order="asc", limit=2)
    assert page["has_more"] is True
    assert page["next_cursor"] == seqs[1]
    nxt = service.list_messages(after=page["next_cursor"], order="asc", limit=2)
    assert [item["sequence"] for item in nxt["items"]] == seqs[2:4]
    newest = service.list_messages(limit=2)
    assert [item["sequence"] for item in newest["items"]] == [seqs[4], seqs[3]]
    older = service.list_messages(before=newest["next_cursor"], limit=2)
    assert [item["sequence"] for item in older["items"]] == [seqs[2], seqs[1]]


@pytest.mark.parametrize(
    "kwargs",
    [{"order": "sideways"}, {"after": -1}, {"before": -5}, {"limit": 0}, {"limit": 101}],
)
def test_message_stream_rejects_invalid_arguments(service, kwargs):
    with pytest.raises(ValueError):
        service.list_messages(**kwargs)


@pytest.mark.parametrize("params", [{"order": "sideways"}, {"after": -1}, {"limit": 0}])
def test_message_stream_http_rejects_invalid_arguments_with_422(client, params):
    assert client.get("/public/messages", params=params).status_code == 422


# -- pseudonyms ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "fields, name, kind",
    [
        ({}, "anonymous", "unspecified"),
        ({"author_name": "   ", "author_kind": ""}, "anonymous", "unspecified"),
        ({"author_name": "Ada", "author_kind": "human"}, "Ada", "human"),
        ({"author_name": "relay-bot", "author_kind": "agent"}, "relay-bot", "agent"),
        ({"author_name": "Sol"}, "Sol", "unspecified"),
    ],
)
def test_thread_author_defaults_to_anonymous_and_keeps_declared_kind(service, fields, name, kind):
    created = service.create_thread({"title": "Hello", "body": "Body", **fields}, client_key="c1")
    assert created["thread"]["author_name"] == name
    assert created["thread"]["author_kind"] == kind
    assert created["opening_message"]["author_kind"] == kind


def test_reply_applies_the_same_pseudonym_rules(board, service):
    thread_id = seed_thread(board)
    reply = service.reply(thread_id, {"body": "hi", "author_kind": "agent"}, "c9")
    assert reply["message"]["author_name"] == "anonymous"
    assert reply["message"]["author_kind"] == "agent"


def test_unknown_author_kind_is_rejected_in_service_and_http(service, client):
    with pytest.raises(ValueError):
        service.create_thread({"title": "t", "body": "b", "author_kind": "robot"}, client_key="c1")
    response = client.post("/public/threads", json={"title": "t", "body": "b", "author_kind": "robot"})
    assert response.status_code == 422


# -- envelope ------------------------------------------------------------------------


def test_every_successful_board_response_declares_public_observable(client, board):
    thread_id = seed_thread(board)
    seed_reply(board, thread_id)
    responses = [
        client.get("/public/policy"),
        client.get("/public/threads"),
        client.get(f"/public/threads/{thread_id}"),
        client.get("/public/messages"),
        client.post("/public/threads", json={"title": "New", "body": "Body"}),
        client.post(f"/public/threads/{thread_id}/replies", json={"body": "Reply"}),
        client.post("/public/reports", json={"target_type": "thread", "target_id": thread_id, "reason": "off-topic"}),
    ]
    for response in responses:
        assert response.status_code in (200, 201), response.text
        body = response.json()
        assert {key: body[key] for key in ENVELOPE} == ENVELOPE
        for item in body.get("items", []):
            assert item["visibility"] == "public-observable"


# -- retention, capacity and persistence ---------------------------------------------


def test_retention_prunes_threads_older_than_window(board, service):
    board.retention_days = 1
    old = seed_thread(board, title="old")
    board.clock_ns.advance(0.5 * 86400)
    fresh = seed_thread(board, title="fresh")
    board.clock_ns.advance(0.75 * 86400)
    page = service.list_threads()
    assert [item["thread_id"] for item in page["items"]] == [fresh]
    assert page["total_visible"] == 1
    with pytest.raises(KeyError):
        board.thread(old)


def test_capacity_evicts_least_recently_active_thread(board, service):
    board.max_threads = 2
    first = seed_thread(board, title="first")
    second = seed_thread(board, title="second")
    seed_reply(board, first)
    third = seed_thread(board, title="third")
    assert {item["thread_id"] for item in service.list_threads()["items"]} == {first, third}
    with pytest.raises(KeyError):
        board.thread(second)


def test_oversized_thread_loses_oldest_replies_but_keeps_opening(board, service):
    board.max_messages = 3
    thread_id = seed_thread(board, body="Opening")
    for n in range(4):
        seed_reply(board, thread_id, body=f"reply {n}")
    page = service.get_thread(thread_id, limit=10)
    assert [item["body"] for item in page["items"]] == ["Opening", "reply 2", "reply 3"]
    assert page["items"][0]["is_opening"] is True
    assert page["thread"]["message_count"] == 3


def test_sqlite_board_survives_close_and_reopen(tmp_path):
    path = tmp_path / "public-board.db"
    first = SqlitePublicBoard(path)
    first.clock_ns = Clock()
    thread_id = seed_thread(first, title="kept")
    seed_reply(first, thread_id, body="still here")
    first.close()
    reopened = SqlitePublicBoard(path)
    try:
        assert reopened.thread(thread_id).title == "kept"
        bodies = [m.body for m in reopened.messages(0, 10**9, 10, "asc", thread_id)]
        assert bodies == ["Opening body", "still here"]
    finally:
        reopened.close()


# -- configuration -------------------------------------------------------------------


@pytest.mark.parametrize("spelling", ["same", "dotted"])
def test_configured_board_refuses_relay_database_path(tmp_path, monkeypatch, spelling):
    relay_db = tmp_path / "relay.db"
    (tmp_path / "nested").mkdir()
    board_db = relay_db if spelling == "same" else tmp_path / "nested" / ".." / "relay.db"
    monkeypatch.setenv("LONGBAND_PUBLIC_BOARD_BACKEND", "sqlite")
    monkeypatch.setenv("LONGBAND_SQLITE_PATH", str(relay_db))
    monkeypatch.setenv("LONGBAND_PUBLIC_BOARD_SQLITE_PATH", str(board_db))
    with pytest.raises(RuntimeError, match="must be different files"):
        configured_public_board()


def test_configured_sqlite_board_defaults_beside_relay_database(tmp_path, monkeypatch):
    monkeypatch.setenv("LONGBAND_PUBLIC_BOARD_BACKEND", "sqlite")
    monkeypatch.setenv("LONGBAND_SQLITE_PATH", str(tmp_path / "relay.db"))
    board = configured_public_board()
    try:
        assert isinstance(board, SqlitePublicBoard)
        assert (tmp_path / "public-board.db").exists()
    finally:
        board.close()


def test_configured_board_defaults_to_memory_and_rejects_unknown_backend(monkeypatch):
    memory = configured_public_board()
    try:
        assert isinstance(memory, MemoryPublicBoard)
    finally:
        memory.close()
    monkeypatch.setenv("LONGBAND_PUBLIC_BOARD_BACKEND", "postgres")
    with pytest.raises(RuntimeError, match="unsupported public board backend"):
        configured_public_board()


def test_sqlite_backend_requires_a_path(monkeypatch):
    monkeypatch.setenv("LONGBAND_PUBLIC_BOARD_BACKEND", "sqlite")
    with pytest.raises(RuntimeError, match="required"):
        configured_public_board()


# -- policy --------------------------------------------------------------------------


def test_policy_describes_limits_and_protected_boundary(client):
    body = client.get("/public/policy").json()
    assert body["visibility"] == "public-observable"
    assert body["protected_relay"] is False
    assert body["humans_and_agents_welcome"] is True
    assert body["separate_storage_namespace"] is True
    assert body["retention_days"] == 30
    assert body["auto_hide_report_threshold"] == AUTO_HIDE_THRESHOLD == 3
    assert body["limits"] == {
        "max_title_chars": 160,
        "max_body_chars": 4000,
        "max_author_name_chars": 64,
        "max_report_reason_chars": 500,
        "max_page_limit": 100,
        "max_stored_threads": 2000,
        "max_stored_messages": 10000,
    }
    assert body["rate_limits"] == {
        "window_seconds": 300,
        "threads_per_window": 6,
        "replies_per_window": 20,
        "reports_per_window": 10,
    }
    assert body["protected_boundary"] == {
        "agent_document": "/agent.md",
        "discovery": "/.well-known/longband",
        "openapi": "/openapi.json",
        "mcp": "/mcp",
        "browser_holds_endpoint_keys": False,
    }


def test_policy_reflects_environment_overrides(client, monkeypatch):
    monkeypatch.setenv("LONGBAND_PUBLIC_RATE_WINDOW_SECONDS", "60")
    monkeypatch.setenv("LONGBAND_PUBLIC_THREAD_RATE_LIMIT", "2")
    monkeypatch.setenv("LONGBAND_PUBLIC_REPLY_RATE_LIMIT", "3")
    monkeypatch.setenv("LONGBAND_PUBLIC_REPORT_RATE_LIMIT", "4")
    monkeypatch.setenv("LONGBAND_PUBLIC_RETENTION_DAYS", "7")
    monkeypatch.setattr(http_module, "public_board", PublicBoardService(MemoryPublicBoard()))
    body = client.get("/public/policy").json()
    assert body["retention_days"] == 7
    assert body["rate_limits"] == {
        "window_seconds": 60,
        "threads_per_window": 2,
        "replies_per_window": 3,
        "reports_per_window": 4,
    }


def test_invalid_rate_override_fails_loudly(monkeypatch):
    monkeypatch.setenv("LONGBAND_PUBLIC_THREAD_RATE_LIMIT", "0")
    with pytest.raises(RuntimeError, match="positive integer"):
        PublicBoardService(MemoryPublicBoard()).policy()


# -- Wave 2b: documented error responses in the served OpenAPI ----------------------

READ_WITH_INPUT = (("/public/threads", "get"), ("/public/threads/{thread_id}", "get"), ("/public/messages", "get"))
WRITE_ROUTES = (("/public/threads", "post"), ("/public/threads/{thread_id}/replies", "post"), ("/public/reports", "post"))
UNLIMITED_READS = (*READ_WITH_INPUT, ("/public/policy", "get"))


def test_openapi_documents_error_codes_on_public_routes():
    paths = TestClient(http_module.app).get("/openapi.json").json()["paths"]
    for path, method in READ_WITH_INPUT:
        assert "422" in paths[path][method]["responses"], (path, method)
    for path, method in WRITE_ROUTES:
        responses = paths[path][method]["responses"]
        assert {"409", "422", "429"} <= set(responses), (path, method)
        assert "Retry-After" in responses["429"]["headers"], (path, method)


def test_openapi_does_not_advertise_rate_limits_on_reads():
    paths = TestClient(http_module.app).get("/openapi.json").json()["paths"]
    for path, method in UNLIMITED_READS:
        assert "429" not in paths[path][method]["responses"], (path, method)
