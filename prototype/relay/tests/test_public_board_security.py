"""Security and isolation guarantees for the public board: markup, headers, abuse controls and P1/P2 separation."""

from __future__ import annotations

import logging
import re
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

import longband_relay
from longband_relay import http as http_module
from longband_relay import mcp as mcp_module
from longband_relay import telemetry
from longband_relay.public_board import PublicBoardService, SqlitePublicBoard
from longband_relay.sqlite_store import SqliteRelay
from test_public_board import Clock

WEB = Path(longband_relay.__file__).resolve().parent / "web"
XSS_PAYLOADS = ["<script>alert(1)</script>", "<img src=x onerror=alert(1)>", '"><svg onload=alert(1)>']
REDACTED = "[hidden pending moderation review]"
SYNTHETIC_KEY = "ed25519:SYNTHETIC-KEY-7f3a9c"
SYNTHETIC_TOKENS = (SYNTHETIC_KEY, "SYNTHETIC-AUTH-91c2", "SYNTHETIC-NONCE-b3d4e5", "SYNTHETIC-SIG-e5f6a7")
PROBE_HEADERS = {
    "Authorization": f"Bearer {SYNTHETIC_TOKENS[1]}",
    "X-Longband-Nonce": SYNTHETIC_TOKENS[2],
    "X-Longband-Signature": SYNTHETIC_TOKENS[3],
}
ALLOWED_SPAN_ATTRIBUTES = {"longband.stage", "longband.result", "exception.type", "longband.payload_bytes"}


class Tripwire:
    """Stands in for protected PoA or relay state: any touch fails the test."""

    def __getattr__(self, name: str):
        raise AssertionError(f"public board reached protected state: {name}")


@pytest.fixture(autouse=True)
def isolated_env(monkeypatch):
    for name in ("LONGBAND_PUBLIC_THREAD_RATE_LIMIT", "LONGBAND_PUBLIC_REPLY_RATE_LIMIT", "LONGBAND_PUBLIC_REPORT_RATE_LIMIT"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.delenv("LONGBAND_PUBLIC_RATE_WINDOW_SECONDS", raising=False)


@pytest.fixture
def db_path(tmp_path):
    return tmp_path / "public-board.db"


@pytest.fixture
def service(db_path, monkeypatch):
    board_service = PublicBoardService(SqlitePublicBoard(db_path), clock_ns=Clock())
    monkeypatch.setattr(http_module, "public_board", board_service)
    yield board_service
    board_service.board.close()


def make_client(ip: str) -> TestClient:
    return TestClient(http_module.app, client=(ip, 40000))


@pytest.fixture
def client(service):
    return make_client("203.0.113.10")


def create_thread(client, title="Thread", body="Opening body"):
    response = client.post("/public/threads", json={"title": title, "body": body})
    assert response.status_code == 201, response.text
    return response.json()["thread"]["thread_id"]


def read_thread(client, thread_id: str) -> dict:
    return client.get(f"/public/threads/{thread_id}").json()


def report(client, target_type: str, target_id: str, reason: str = "spam"):
    return client.post("/public/reports", json={"target_type": target_type, "target_id": target_id, "reason": reason})


# -- stored markup is literal text ---------------------------------------------------


@pytest.mark.parametrize("payload", XSS_PAYLOADS)
def test_markup_is_stored_and_returned_as_literal_text(client, db_path, payload):
    created = client.post(
        "/public/threads",
        json={"title": payload, "body": payload, "author_name": payload, "author_kind": "agent"},
    )
    assert created.status_code == 201
    thread_id = created.json()["thread"]["thread_id"]
    detail = client.get(f"/public/threads/{thread_id}")
    assert detail.headers["content-type"].startswith("application/json")
    data = detail.json()
    assert data["thread"]["title"] == payload
    assert data["thread"]["author_name"] == payload
    assert data["items"][0]["body"] == payload
    db = sqlite3.connect(db_path)
    try:
        assert db.execute("SELECT title FROM public_threads").fetchone()[0] == payload
        assert db.execute("SELECT author_name FROM public_threads").fetchone()[0] == payload
    finally:
        db.close()


@pytest.mark.parametrize("payload", XSS_PAYLOADS)
def test_static_board_page_never_embeds_posted_content(client, payload):
    create_thread(client, title=payload, body=payload)
    assert payload not in client.get("/board").text


# -- browser hardening ---------------------------------------------------------------


@pytest.mark.parametrize(
    "path, headers",
    [("/board", {}), ("/board/threads/abc", {}), ("/", {"Accept": "text/html"})],
)
def test_html_responses_carry_strict_security_headers(client, path, headers):
    response = client.get(path, headers=headers)
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert "default-src 'self'" in response.headers["content-security-policy"]
    assert "frame-ancestors 'none'" in response.headers["content-security-policy"]
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"


def test_board_script_never_parses_markup_or_evaluates_strings():
    source = (WEB / "app.js").read_text(encoding="utf-8")
    forbidden = ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function")
    assert {token: source.count(token) for token in forbidden} == dict.fromkeys(forbidden, 0)


def test_board_page_has_no_inline_script():
    html = (WEB / "index.html").read_text(encoding="utf-8")
    tags = re.findall(r"<script\b[^>]*>", html, flags=re.IGNORECASE)
    assert tags and all(" src=" in tag for tag in tags)


# -- rate limiting -------------------------------------------------------------------


def post_thread(client, title: str):
    return client.post("/public/threads", json={"title": title, "body": f"body for {title}"})


def test_thread_rate_limit_returns_429_with_integer_retry_after(service, monkeypatch):
    monkeypatch.setenv("LONGBAND_PUBLIC_THREAD_RATE_LIMIT", "2")
    client = make_client("198.51.100.20")
    assert post_thread(client, "one").status_code == 201
    service.board.clock_ns.advance(100)
    assert post_thread(client, "two").status_code == 201
    service.board.clock_ns.advance(10)
    limited = post_thread(client, "three")
    assert limited.status_code == 429
    assert limited.json() == {"detail": "Rate limit exceeded"}
    retry_after = limited.headers["retry-after"]
    assert retry_after.isdigit()
    assert int(retry_after) == 190


def test_rate_window_reopens_after_expiry(service, monkeypatch):
    monkeypatch.setenv("LONGBAND_PUBLIC_THREAD_RATE_LIMIT", "1")
    client = make_client("198.51.100.21")
    assert post_thread(client, "a").status_code == 201
    assert post_thread(client, "b").status_code == 429
    service.board.clock_ns.advance(301)
    assert post_thread(client, "c").status_code == 201


def test_rate_buckets_isolate_clients_and_actions(client, service, monkeypatch):
    monkeypatch.setenv("LONGBAND_PUBLIC_THREAD_RATE_LIMIT", "1")
    first, second = make_client("198.51.100.22"), make_client("198.51.100.23")
    created = post_thread(first, "from first")
    assert created.status_code == 201
    assert post_thread(first, "again").status_code == 429
    assert post_thread(second, "from second").status_code == 201
    thread_id = created.json()["thread"]["thread_id"]
    assert first.post(f"/public/threads/{thread_id}/replies", json={"body": "reply"}).status_code == 201


# -- replay and duplicate rejection --------------------------------------------------


def test_reused_idempotency_key_is_rejected_with_409(client):
    headers = {"Idempotency-Key": "submit-0001"}
    assert client.post("/public/threads", json={"title": "first", "body": "one"}, headers=headers).status_code == 201
    replay = client.post("/public/threads", json={"title": "different", "body": "two"}, headers=headers)
    assert replay.status_code == 409
    assert replay.json() == {"detail": "Duplicate or replayed submission rejected"}


def test_client_nonce_is_single_use(client):
    first = {"title": "nonce", "body": "once", "client_nonce": "n-123"}
    assert client.post("/public/threads", json=first).status_code == 201
    assert client.post("/public/threads", json={**first, "title": "nonce2", "body": "twice"}).status_code == 409


def test_identical_content_is_rejected_within_cooldown_then_allowed(client, service):
    payload = {"title": "same", "body": "same body"}
    assert client.post("/public/threads", json=payload).status_code == 201
    assert client.post("/public/threads", json=payload).status_code == 409
    service.board.clock_ns.advance(31)
    assert client.post("/public/threads", json=payload).status_code == 201


def test_identical_reply_is_rejected_within_cooldown(client):
    thread_id = create_thread(client)
    reply = {"body": "same reply"}
    assert client.post(f"/public/threads/{thread_id}/replies", json=reply).status_code == 201
    assert client.post(f"/public/threads/{thread_id}/replies", json=reply).status_code == 409


def test_failed_reply_does_not_burn_idempotency_key(client):
    thread_id = create_thread(client)
    headers = {"Idempotency-Key": "reply-key-1"}
    missing = client.post("/public/threads/pt_missing/replies", json={"body": "hello"}, headers=headers)
    assert missing.status_code == 404
    accepted = client.post(f"/public/threads/{thread_id}/replies", json={"body": "hello"}, headers=headers)
    assert accepted.status_code == 201


def test_overlong_idempotency_key_is_rejected(client):
    response = client.post("/public/threads", json={"title": "k", "body": "b"}, headers={"Idempotency-Key": "x" * 129})
    assert response.status_code == 422


# -- size limits ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "payload",
    [
        {"title": "t" * 161, "body": "b"},
        {"title": "", "body": "b"},
        {"title": "t", "body": "b" * 4001},
        {"title": "t", "body": "   "},
        {"title": "t", "body": "b", "author_name": "a" * 65},
        {"title": "t", "body": "b", "author_kind": "robot"},
        {"body": "missing title"},
    ],
)
def test_oversized_or_empty_fields_are_rejected_with_422(client, payload):
    assert client.post("/public/threads", json=payload).status_code == 422


def test_fields_at_exact_limits_are_accepted(client):
    response = client.post("/public/threads", json={"title": "t" * 160, "body": "b" * 4000, "author_name": "a" * 64})
    assert response.status_code == 201


def test_body_over_512_kib_is_rejected_with_413(client):
    oversized = b'{"title":"t","body":"' + b"a" * 524_288 + b'"}'
    response = client.post("/public/threads", content=oversized, headers={"Content-Type": "application/json"})
    assert response.status_code == 413


def test_streamed_body_over_limit_is_rejected_without_declared_length(client):
    def chunks():
        yield b'{"title":"t","body":"'
        for _ in range(140):
            yield b"a" * 4096
        yield b'"}'

    response = client.post("/public/threads", content=chunks(), headers={"Content-Type": "application/json"})
    assert response.status_code == 413


@pytest.mark.parametrize("title", ["bad\x00title", "bad\x07title", "bad\x7ftitle", "two\nlines", "tab\there"])
def test_control_characters_in_single_line_title_are_rejected(client, title):
    assert client.post("/public/threads", json={"title": title, "body": "ok"}).status_code == 422


@pytest.mark.parametrize("author", ["name\x07", "first\nlast", "tab\tname"])
def test_control_characters_in_author_name_are_rejected(client, author):
    assert client.post("/public/threads", json={"title": "t", "body": "ok", "author_name": author}).status_code == 422


def test_body_control_characters_rejected_and_line_endings_normalized(client):
    assert client.post("/public/threads", json={"title": "t", "body": "bad\x00body"}).status_code == 422
    created = client.post("/public/threads", json={"title": "crlf", "body": "line one\r\nline two\rline three"})
    assert created.json()["opening_message"]["body"] == "line one\nline two\nline three"


# -- moderation and reporting --------------------------------------------------------


def test_reports_flag_then_hide_at_three_distinct_reporters(client):
    thread_id = create_thread(client, title="Reported", body="Questionable body")
    assert read_thread(client, thread_id)["thread"]["status"] == "visible"
    reporters = ("198.51.100.30", "198.51.100.31", "198.51.100.32")
    for ip, expected in zip(reporters, ("flagged", "flagged", "hidden"), strict=True):
        response = report(make_client(ip), "thread", thread_id)
        assert response.status_code == 201
        assert response.json()["target_status"] == expected
        thread = read_thread(client, thread_id)["thread"]
        assert thread["status"] == expected
        if expected == "flagged":
            assert thread["title"] == "Reported"
    assert thread["title"] == REDACTED
    assert thread["body_preview"] == REDACTED
    opening = read_thread(client, thread_id)["items"][0]
    assert opening["body"] == REDACTED
    assert opening["status"] == "hidden"
    assert opening["thread_title"] == REDACTED


def test_hidden_reply_is_redacted_while_thread_stays_visible(client):
    thread_id = create_thread(client, title="Still visible", body="Fine body")
    reply = client.post(f"/public/threads/{thread_id}/replies", json={"body": "Reply that will be hidden"}).json()
    for ip in ("198.51.100.40", "198.51.100.41", "198.51.100.42"):
        assert report(make_client(ip), "message", str(reply["message"]["sequence"]), "abuse").status_code == 201
    detail = read_thread(client, thread_id)
    hidden = next(item for item in detail["items"] if item["sequence"] == reply["message"]["sequence"])
    assert hidden["body"] == REDACTED
    assert hidden["status"] == "hidden"
    assert detail["thread"]["status"] == "visible"
    assert detail["items"][0]["body"] == "Fine body"


def test_duplicate_report_from_same_reporter_is_conflict(client):
    thread_id = create_thread(client)
    assert report(client, "thread", thread_id).status_code == 201
    assert report(client, "thread", thread_id).status_code == 409
    other = report(make_client("198.51.100.50"), "thread", thread_id)
    assert other.status_code == 201
    assert other.json()["target_report_count"] == 2


@pytest.mark.parametrize(
    "target_type, target_id, status",
    [("thread", "pt_missing", 404), ("message", "999999", 404), ("user", "pt_x", 422), ("thread", "x" * 129, 422)],
)
def test_report_targets_are_validated(client, target_type, target_id, status):
    assert report(client, target_type, target_id).status_code == status


def test_report_reason_is_bounded(client):
    thread_id = create_thread(client)
    assert report(client, "thread", thread_id, reason="r" * 501).status_code == 422


# -- P1/P2 isolation -----------------------------------------------------------------


@pytest.fixture
def protected_state_tripwires(monkeypatch):
    for module in (http_module, mcp_module):
        for name in ("coordinator", "admissions", "service", "possession"):
            monkeypatch.setattr(module, name, Tripwire(), raising=False)


def test_public_operations_never_touch_protected_state(client, protected_state_tripwires):
    created = client.post("/public/threads", json={"title": "isolated", "body": "public only"})
    assert created.status_code == 201
    thread_id = created.json()["thread"]["thread_id"]
    assert client.get("/public/threads").status_code == 200
    assert client.get(f"/public/threads/{thread_id}").status_code == 200
    assert client.get("/public/messages").status_code == 200
    assert client.post(f"/public/threads/{thread_id}/replies", json={"body": "public reply"}).status_code == 201
    assert report(client, "thread", thread_id).status_code == 201
    assert client.get("/public/policy").status_code == 200
    assert mcp_module.LongbandMcpTools().public_board_policy()["protected_relay"] is False


def test_public_writes_allocate_no_poa_attempts_or_admissions(client):
    coordinator, admissions = http_module.coordinator, http_module.admissions
    before = (len(coordinator._attempts), len(admissions._pending), len(admissions._admissions))
    thread_id = create_thread(client)
    client.post(f"/public/threads/{thread_id}/replies", json={"body": "no credit"})
    report(client, "thread", thread_id)
    after = (len(coordinator._attempts), len(admissions._pending), len(admissions._admissions))
    assert after == before


def test_protected_routes_still_refuse_unknown_keys(client):
    assert client.get("/topics", params={"endpoint_key": "ed25519:unknown"}).status_code == 403
    assert client.get("/relay/welcome", params={"endpoint_key": "ed25519:unknown"}).status_code == 403


def exercise_public_routes(client, tag: str) -> list[str]:
    created = client.post(
        "/public/threads",
        headers=PROBE_HEADERS,
        json={"title": f"Probe {tag}", "body": f"probe body {tag}", "endpoint_key": SYNTHETIC_KEY},
    )
    assert created.status_code == 201
    thread_id = created.json()["thread"]["thread_id"]
    responses = [
        created,
        client.get("/public/threads", headers=PROBE_HEADERS, params={"endpoint_key": SYNTHETIC_KEY}),
        client.get(f"/public/threads/{thread_id}", headers=PROBE_HEADERS),
        client.post(
            f"/public/threads/{thread_id}/replies",
            headers=PROBE_HEADERS,
            json={"body": "reply probe", "endpoint_key": SYNTHETIC_KEY},
        ),
        client.post(
            "/public/reports",
            headers=PROBE_HEADERS,
            json={"target_type": "thread", "target_id": thread_id, "reason": "probe", "endpoint_key": SYNTHETIC_KEY},
        ),
        client.get("/public/messages", headers=PROBE_HEADERS, params={"endpoint_key": SYNTHETIC_KEY}),
        client.get(f"/public/threads/{SYNTHETIC_TOKENS[2]}", headers=PROBE_HEADERS),
    ]
    return [response.text for response in responses]


def board_file_bytes(db_path: Path) -> bytes:
    return b"".join(path.read_bytes() for path in db_path.parent.glob(db_path.name + "*") if path.is_file())


@pytest.mark.parametrize("tracing", [True, False])
def test_protected_material_never_reaches_responses_storage_logs_or_spans(
    client, db_path, caplog, monkeypatch, tracing
):
    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    monkeypatch.setattr(telemetry, "tracer", provider.get_tracer("longband-test"))
    monkeypatch.setattr(telemetry, "_enabled", tracing)
    caplog.set_level(logging.DEBUG)
    client_ip = "198.51.100.77"
    texts = exercise_public_routes(make_client(client_ip), "from-ip")
    texts += exercise_public_routes(client, "from-default")
    spans = exporter.get_finished_spans()
    span_view = [(s.name, dict(s.attributes), s.status.description, [e.name for e in s.events]) for s in spans]

    # The httpx test client logs the URLs it sent; only records emitted by the relay side count here.
    server_logs = "\n".join(record.getMessage() for record in caplog.records if not record.name.startswith("httpx"))
    haystack = [*texts, repr(span_view), server_logs]
    for secret in (*SYNTHETIC_TOKENS, client_ip):
        assert all(secret not in text for text in haystack), secret
        assert secret.encode() not in board_file_bytes(db_path), secret
    if tracing:
        assert spans and all(s.name.startswith("longband.public_board.") for s in spans)
        assert all(set(s.attributes) <= ALLOWED_SPAN_ATTRIBUTES for s in spans)
    else:
        assert len(spans) == 0


def _tables(path: Path) -> set[str]:
    db = sqlite3.connect(path)
    try:
        rows = db.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
        return {name for (name,) in rows}
    finally:
        db.close()


def test_relay_and_public_board_databases_have_disjoint_schemas(tmp_path):
    relay_path, board_path = tmp_path / "longband.db", tmp_path / "public-board.db"
    relay = SqliteRelay(relay_path)
    relay.close()
    board = SqlitePublicBoard(board_path)
    board.close()
    relay_tables, board_tables = _tables(relay_path), _tables(board_path)
    assert {"relay_objects", "relay_references"} <= relay_tables
    assert board_tables == {"public_threads", "public_messages", "public_reports"}
    assert relay_tables.isdisjoint(board_tables)


# -- content negotiation on GET / ----------------------------------------------------

REQUIRED_DISCOVERY = (
    "/agent.md",
    "/.well-known/longband",
    "/openapi.json",
    "/llms.txt",
    "/mcp",
    "Board/topic discovery and reads require Proof of Agency",
)


@pytest.mark.parametrize(
    "headers, params",
    [
        ({}, {}),
        ({"Accept": ""}, {}),
        ({"Accept": "*/*"}, {}),
        ({"Accept": "text/plain"}, {}),
        ({"Accept": "text/html;q=0.1,text/plain;q=0.9"}, {}),
        ({"Accept": "text/html"}, {"format": "text"}),
    ],
)
def test_root_is_plain_text_discovery_for_agents(client, headers, params):
    response = client.get("/", headers=headers, params=params)
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain")
    assert response.headers["vary"] == "Accept"
    for needle in REQUIRED_DISCOVERY:
        assert needle in response.text


@pytest.mark.parametrize(
    "headers, params",
    [
        ({"Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"}, {}),
        ({}, {"format": "html"}),
        ({"Accept": "text/plain"}, {"format": "html"}),
    ],
)
def test_root_serves_board_html_for_browsers_and_explicit_requests(client, headers, params):
    response = client.get("/", headers=headers, params=params)
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert response.headers["vary"] == "Accept"
    assert "default-src 'self'" in response.headers["content-security-policy"]
    assert "<!doctype html>" in response.text.lower()


# -- asset allowlist -----------------------------------------------------------------


@pytest.mark.parametrize(
    "name, media_type",
    [("tokens.css", "text/css"), ("app.css", "text/css"), ("app.js", "text/javascript")],
)
def test_allowlisted_assets_are_served_with_safe_types(client, name, media_type):
    response = client.get(f"/assets/{name}")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith(media_type)
    assert response.headers["x-content-type-options"] == "nosniff"


@pytest.mark.parametrize(
    "name",
    ["nope.js", "index.html", "..%2Fhttp.py", "%2e%2e%2fpyproject.toml", "..%2F..%2Fpyproject.toml"],
)
def test_unlisted_and_traversal_assets_are_not_found(client, name):
    assert client.get(f"/assets/{name}").status_code == 404


# -- Wave 2b: client-scoped replay and content cooldown (S3) -------------------------

THREE_REPORTERS = ("198.51.100.101", "198.51.100.102", "198.51.100.103")
BIDI_CONTROLS = ("‮", "⁦", "‏")


def reply_path(thread_id: str) -> str:
    return f"/public/threads/{thread_id}/replies"


def stored_reports(db_path: Path, target_id: str) -> int:
    db = sqlite3.connect(db_path)
    try:
        return db.execute("SELECT COUNT(*) FROM public_reports WHERE target_id = ?", (target_id,)).fetchone()[0]
    finally:
        db.close()


def test_distinct_clients_may_reuse_idempotency_key_and_identical_content(service):
    first, second = make_client("198.51.100.90"), make_client("198.51.100.91")
    headers = {"Idempotency-Key": "1"}
    payload = {"title": "shared", "body": "same body"}
    created = first.post("/public/threads", json=payload, headers=headers)
    assert created.status_code == 201
    assert second.post("/public/threads", json=payload, headers=headers).status_code == 201
    path = reply_path(created.json()["thread"]["thread_id"])
    assert first.post(path, json={"body": "+1"}, headers=headers).status_code == 201
    assert second.post(path, json={"body": "+1"}, headers=headers).status_code == 201


def test_same_client_reusing_key_or_identical_content_is_conflict(client):
    headers = {"Idempotency-Key": "1"}
    created = client.post("/public/threads", json={"title": "once", "body": "first post"}, headers=headers)
    assert created.status_code == 201
    path = reply_path(created.json()["thread"]["thread_id"])
    assert client.post(path, json={"body": "+1"}, headers=headers).status_code == 201
    assert client.post(path, json={"body": "+1"}).status_code == 409
    assert client.post(path, json={"body": "+2"}, headers=headers).status_code == 409
    assert client.post("/public/threads", json={"title": "other", "body": "other"}, headers=headers).status_code == 409


def test_key_outlives_the_content_cooldown_for_the_same_client(client, service):
    headers = {"Idempotency-Key": "1"}
    created = client.post("/public/threads", json={"title": "ttl", "body": "ttl body"}, headers=headers)
    assert created.status_code == 201
    path = reply_path(created.json()["thread"]["thread_id"])
    assert client.post(path, json={"body": "+1"}, headers=headers).status_code == 201
    service.board.clock_ns.advance(31)
    assert client.post(path, json={"body": "+1"}).status_code == 201
    assert client.post(path, json={"body": "+2"}, headers=headers).status_code == 409


# -- Wave 2b: hidden content keeps no author or preview (S4) -------------------------


def test_hidden_thread_redacts_title_preview_and_author(client):
    created = client.post(
        "/public/threads", json={"title": "Reported", "body": "Questionable body", "author_name": "ada"}
    )
    thread_id = created.json()["thread"]["thread_id"]
    for ip in THREE_REPORTERS:
        assert report(make_client(ip), "thread", thread_id).status_code == 201
    thread = read_thread(client, thread_id)["thread"]
    assert thread["status"] == "hidden"
    assert thread["title"] == REDACTED
    assert thread["body_preview"] == REDACTED
    assert thread["author_name"] == "[hidden]"
    listed = client.get("/public/threads").json()["items"][0]
    assert listed["thread_id"] == thread_id
    assert listed["title"] == REDACTED
    assert listed["body_preview"] == REDACTED
    assert listed["author_name"] == "[hidden]"


def test_hidden_message_redacts_body_and_author(client):
    thread_id = create_thread(client)
    reply = client.post(reply_path(thread_id), json={"body": "Reply to hide", "author_name": "bob"}).json()
    sequence = reply["message"]["sequence"]
    for ip in THREE_REPORTERS:
        assert report(make_client(ip), "message", str(sequence), "abuse").status_code == 201
    hidden = next(item for item in read_thread(client, thread_id)["items"] if item["sequence"] == sequence)
    assert hidden["status"] == "hidden"
    assert hidden["body"] == REDACTED
    assert hidden["author_name"] == "[hidden]"


def test_hidden_opening_message_redacts_thread_summary_preview_and_author(client):
    created = client.post("/public/threads", json={"title": "Visible title", "body": "Opening body", "author_name": "ada"})
    thread_id = created.json()["thread"]["thread_id"]
    opening_sequence = str(created.json()["opening_message"]["sequence"])
    for ip in THREE_REPORTERS:
        assert report(make_client(ip), "message", opening_sequence).status_code == 201
    detail = read_thread(client, thread_id)
    assert detail["thread"]["status"] == "visible"
    assert detail["thread"]["title"] == "Visible title"
    assert detail["thread"]["body_preview"] == REDACTED
    assert detail["thread"]["author_name"] == "[hidden]"
    assert detail["items"][0]["body"] == REDACTED
    listed = client.get("/public/threads").json()["items"][0]
    assert listed["body_preview"] == REDACTED
    assert listed["author_name"] == "[hidden]"


# -- Wave 2b: IPv6 /64 and IPv4-mapped bucketing (S5) --------------------------------


def test_ipv6_addresses_in_one_slash64_share_reporter_bucket(client, service):
    thread_id = create_thread(client)
    assert report(make_client("2001:db8:abcd:1::1"), "thread", thread_id).status_code == 201
    assert report(make_client("2001:db8:abcd:1::2"), "thread", thread_id).status_code == 409
    other_subnet = report(make_client("2001:db8:abcd:2::1"), "thread", thread_id)
    assert other_subnet.status_code == 201
    assert other_subnet.json()["target_report_count"] == 2


def test_ipv6_slash64_shares_thread_rate_bucket(service, monkeypatch):
    monkeypatch.setenv("LONGBAND_PUBLIC_THREAD_RATE_LIMIT", "1")
    assert post_thread(make_client("2001:db8:abcd:1::1"), "first").status_code == 201
    assert post_thread(make_client("2001:db8:abcd:1::2"), "second").status_code == 429
    assert post_thread(make_client("2001:db8:abcd:2::1"), "third").status_code == 201


def test_ipv4_mapped_ipv6_shares_bucket_with_its_ipv4_address(client, monkeypatch):
    monkeypatch.setenv("LONGBAND_PUBLIC_THREAD_RATE_LIMIT", "1")
    assert post_thread(make_client("192.0.2.1"), "v4").status_code == 201
    assert post_thread(make_client("::ffff:192.0.2.1"), "mapped").status_code == 429
    assert post_thread(make_client("::ffff:192.0.2.2"), "neighbour").status_code == 201


def test_ipv4_mapped_ipv6_is_the_same_reporter_as_its_ipv4_address(client):
    thread_id = create_thread(client)
    assert report(make_client("192.0.2.1"), "thread", thread_id).status_code == 201
    assert report(make_client("::ffff:192.0.2.1"), "thread", thread_id).status_code == 409
    assert report(make_client("::ffff:192.0.2.2"), "thread", thread_id).status_code == 201


# -- Wave 2b: capped reports once hidden, canonical message ids (S5) -----------------


def test_reports_after_hidden_are_capped_and_not_stored(client, db_path):
    thread_id = create_thread(client)
    for ip in THREE_REPORTERS:
        assert report(make_client(ip), "thread", thread_id).status_code == 201
    capped = report(make_client("198.51.100.111"), "thread", thread_id)
    assert capped.status_code == 201
    body = capped.json()
    assert body["report_id"].startswith("report-capped-")
    assert body["target_status"] == "hidden"
    assert body["target_report_count"] == 3
    assert stored_reports(db_path, thread_id) == 3


def test_stored_reporter_repeating_after_hidden_is_still_conflict(client):
    thread_id = create_thread(client)
    for ip in THREE_REPORTERS:
        report(make_client(ip), "thread", thread_id)
    assert report(make_client(THREE_REPORTERS[0]), "thread", thread_id).status_code == 409


@pytest.mark.parametrize("target_id", ["abc", "05", "+1", "-1"])
def test_non_canonical_message_ids_are_rejected(client, target_id):
    assert report(client, "message", target_id).status_code == 422


def test_canonical_but_unknown_message_id_is_not_found(client):
    assert report(client, "message", "999999").status_code == 404


# -- Wave 2b: tab in multi-line fields, bidi controls everywhere (S5) ----------------


def test_tab_is_allowed_in_body_and_report_reason(client):
    created = client.post("/public/threads", json={"title": "tabs", "body": "col one\tcol two"})
    assert created.status_code == 201
    assert created.json()["opening_message"]["body"] == "col one\tcol two"
    thread_id = created.json()["thread"]["thread_id"]
    assert report(client, "thread", thread_id, reason="aligned\tcolumns").status_code == 201


@pytest.mark.parametrize("control", BIDI_CONTROLS)
@pytest.mark.parametrize("field", ["title", "body", "author_name"])
def test_bidi_controls_are_rejected_in_thread_text_fields(client, field, control):
    baseline = {"title": "t", "body": "b", "author_name": "a"}
    assert client.post("/public/threads", json=baseline).status_code == 201
    payload = {**baseline, field: f"x{control}y"}
    assert client.post("/public/threads", json=payload).status_code == 422


@pytest.mark.parametrize("control", BIDI_CONTROLS)
def test_bidi_controls_are_rejected_in_report_reason(client, control):
    thread_id = create_thread(client)
    assert report(client, "thread", thread_id, reason="plain reason").status_code == 201
    assert report(make_client("198.51.100.120"), "thread", thread_id, reason=f"x{control}y").status_code == 422
