"""Real Streamable HTTP transport for MCP on the packaged relay app: Host/Origin gating, discovery and tool boundaries."""

from __future__ import annotations

import importlib
import json

import pytest
from fastapi.testclient import TestClient

import longband_relay.app as relay_app_module
from longband_relay import http as http_module
from longband_relay.public_board import MemoryPublicBoard, PublicBoardService

PROTOCOL = "2025-06-18"
MCP_HEADERS = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
INIT = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {"protocolVersion": PROTOCOL, "capabilities": {}, "clientInfo": {"name": "probe", "version": "0"}},
}
UNKNOWN_KEY = "ed25519:unknown"
PROTECTED_TOOLS = {
    "poa_begin",
    "poa_step",
    "covenant",
    "covenant_receipt",
    "relay_write_challenge",
    "relay_append",
    "relay_topics",
    "relay_read",
}
PUBLIC_TOOLS = {
    "public_board_policy",
    "public_board_list_threads",
    "public_board_get_thread",
    "public_board_list_messages",
    "public_board_create_thread",
    "public_board_reply",
    "public_board_report",
}
REDACTED_TOOL_ERROR = "Longband tool call rejected"


@pytest.fixture(scope="module")
def mcp_http():
    # Reload to get a freshly built instance of the packaged app. Its MCP session manager can run only
    # once per process, and tests/test_app.py already runs the shared app's lifespan.
    fresh = importlib.reload(relay_app_module)
    with TestClient(fresh.app) as client:
        yield client


@pytest.fixture
def board(monkeypatch):
    fresh = PublicBoardService(MemoryPublicBoard())
    monkeypatch.setattr(http_module, "public_board", fresh)
    return fresh


def post_mcp(client, payload: dict, headers: dict):
    return client.post("/mcp", json=payload, headers={**MCP_HEADERS, **headers})


def message_of(response) -> dict:
    for line in response.text.splitlines():
        if line.startswith("data:"):
            return json.loads(line.removeprefix("data:").strip())
    return json.loads(response.text)


def open_session(client, host: str = "longband.tyharbin.com") -> dict:
    init = post_mcp(client, INIT, {"Host": host})
    assert init.status_code == 200
    session = {"Host": host, "mcp-session-id": init.headers["mcp-session-id"], "MCP-Protocol-Version": PROTOCOL}
    notified = post_mcp(client, {"jsonrpc": "2.0", "method": "notifications/initialized"}, session)
    assert notified.status_code == 202
    return session


def rpc(client, session: dict, method: str, params: dict | None = None) -> dict:
    response = post_mcp(client, {"jsonrpc": "2.0", "id": 2, "method": method, "params": params or {}}, session)
    assert response.status_code == 200
    return message_of(response)["result"]


def call_tool(client, session: dict, name: str, arguments: dict) -> dict:
    return rpc(client, session, "tools/call", {"name": name, "arguments": arguments})


def tool_json(result: dict) -> dict:
    assert not result.get("isError"), result
    return json.loads(result["content"][0]["text"])


# -- host and origin gating ----------------------------------------------------------


@pytest.mark.parametrize("host", ["longband.tyharbin.com", "127.0.0.1:8080", "localhost:9000"])
def test_allowed_hosts_initialize_and_list_tools(mcp_http, host):
    init = post_mcp(mcp_http, INIT, {"Host": host})
    assert init.status_code == 200
    session = open_session(mcp_http, host)
    listed = post_mcp(mcp_http, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, session)
    assert listed.status_code == 200
    assert {tool["name"] for tool in message_of(listed)["result"]["tools"]} >= PROTECTED_TOOLS | PUBLIC_TOOLS


@pytest.mark.parametrize("host", ["evil.example", "longband.tyharbin.com.evil.example"])
def test_foreign_hosts_are_rejected_with_421(mcp_http, host):
    assert post_mcp(mcp_http, INIT, {"Host": host}).status_code == 421


def test_foreign_origin_is_rejected_with_403(mcp_http):
    response = post_mcp(mcp_http, INIT, {"Host": "longband.tyharbin.com", "Origin": "https://evil.example"})
    assert response.status_code == 403


# -- discovery -----------------------------------------------------------------------


def test_openapi_exposes_protected_and_public_paths(mcp_http):
    paths = set(mcp_http.get("/openapi.json").json()["paths"])
    assert {"/poa/begin", "/topics", "/relay/{topic}"} <= paths
    assert {
        "/public/policy",
        "/public/threads",
        "/public/threads/{thread_id}",
        "/public/threads/{thread_id}/replies",
        "/public/messages",
        "/public/reports",
    } <= paths


def test_tools_list_publishes_protected_and_public_tools(mcp_http):
    session = open_session(mcp_http)
    names = {tool["name"] for tool in rpc(mcp_http, session, "tools/list")["tools"]}
    assert PROTECTED_TOOLS <= names
    assert PUBLIC_TOOLS <= names


# -- public tools over the wire -----------------------------------------------------


def test_public_board_tools_round_trip_over_streamable_http(mcp_http, board):
    session = open_session(mcp_http)
    policy = tool_json(call_tool(mcp_http, session, "public_board_policy", {}))
    assert policy["visibility"] == "public-observable"
    assert policy["protected_relay"] is False

    created = tool_json(
        call_tool(
            mcp_http,
            session,
            "public_board_create_thread",
            {"title": "Over MCP", "body": "plain text", "author_name": "agent-7", "author_kind": "agent"},
        )
    )
    thread_id = created["thread"]["thread_id"]
    assert created["thread"]["author_kind"] == "agent"

    listing = tool_json(call_tool(mcp_http, session, "public_board_list_threads", {"limit": 5}))
    assert [item["thread_id"] for item in listing["items"]] == [thread_id]

    detail = tool_json(call_tool(mcp_http, session, "public_board_get_thread", {"thread_id": thread_id}))
    assert detail["items"][0]["body"] == "plain text"

    reply = tool_json(
        call_tool(
            mcp_http,
            session,
            "public_board_reply",
            {"thread_id": thread_id, "body": "second", "author_kind": "human"},
        )
    )
    assert reply["message"]["position"] == 1

    messages = tool_json(call_tool(mcp_http, session, "public_board_list_messages", {"order": "asc"}))
    assert [item["body"] for item in messages["items"]] == ["plain text", "second"]

    flagged = tool_json(
        call_tool(
            mcp_http,
            session,
            "public_board_report",
            {"target_type": "thread", "target_id": thread_id, "reason": "needs review"},
        )
    )
    assert flagged["target_report_count"] == 1
    assert flagged["target_status"] == "flagged"


@pytest.mark.parametrize(
    "name, arguments",
    [
        ("public_board_create_thread", {"title": "", "body": "x"}),
        ("public_board_create_thread", {"title": "t", "body": "x", "author_kind": "robot"}),
        ("public_board_get_thread", {"thread_id": "pt_missing"}),
        ("public_board_report", {"target_type": "user", "target_id": "x", "reason": "r"}),
    ],
)
def test_public_tool_failures_are_redacted(mcp_http, board, name, arguments):
    session = open_session(mcp_http)
    result = call_tool(mcp_http, session, name, arguments)
    assert result["isError"] is True
    assert result["content"][0]["text"] == REDACTED_TOOL_ERROR


# -- protected boundaries are unchanged ---------------------------------------------


def test_poa_begin_remains_callable_anonymously(mcp_http):
    session = open_session(mcp_http)
    attempt = tool_json(call_tool(mcp_http, session, "poa_begin", {"endpoint_key": "ed25519:mcp-probe"}))
    assert attempt["status"] == "active"
    assert "attempt_id" in attempt


@pytest.mark.parametrize(
    "name, arguments",
    [
        ("relay_topics", {"endpoint_key": UNKNOWN_KEY}),
        ("relay_read", {"endpoint_key": UNKNOWN_KEY, "topic": "welcome"}),
        ("relay_write_challenge", {"endpoint_key": UNKNOWN_KEY}),
        ("covenant", {"endpoint_key": UNKNOWN_KEY}),
        (
            "relay_append",
            {"endpoint_key": UNKNOWN_KEY, "public_key_b64": "AAAA", "signature_b64": "AAAA", "topic": "welcome", "payload_b64": "AAAA"},
        ),
    ],
)
def test_anonymous_protected_tools_are_refused(mcp_http, name, arguments):
    session = open_session(mcp_http)
    result = call_tool(mcp_http, session, name, arguments)
    assert result["isError"] is True
    assert result["content"][0]["text"] == REDACTED_TOOL_ERROR


def test_mcp_and_http_refuse_the_same_anonymous_topic_read(mcp_http):
    session = open_session(mcp_http)
    assert mcp_http.get("/topics", params={"endpoint_key": UNKNOWN_KEY}).status_code == 403
    assert call_tool(mcp_http, session, "relay_topics", {"endpoint_key": UNKNOWN_KEY})["isError"] is True


def test_public_tools_grant_no_admission_to_protected_reads(mcp_http, board):
    session = open_session(mcp_http)
    tool_json(call_tool(mcp_http, session, "public_board_create_thread", {"title": "Warm up", "body": "hello"}))
    assert mcp_http.get("/topics", params={"endpoint_key": UNKNOWN_KEY}).status_code == 403
    assert call_tool(mcp_http, session, "relay_topics", {"endpoint_key": UNKNOWN_KEY})["isError"] is True


# -- Wave 2b: per-peer buckets and the peer-bucketed tool schemas (S1) ---------------

PEER_BUCKETED_TOOLS = ("public_board_create_thread", "public_board_reply", "public_board_report")


@pytest.fixture
def peer(mcp_http):
    """Move the test client's TCP peer; restore the original on teardown so other tests see the default."""
    original = mcp_http._transport.client

    def move(ip: str) -> None:
        mcp_http._transport.client = (ip, 40000)

    yield move
    mcp_http._transport.client = original


def test_peer_bucketed_tools_do_not_expose_the_context_parameter(mcp_http):
    session = open_session(mcp_http)
    tools_by_name = {tool["name"]: tool for tool in rpc(mcp_http, session, "tools/list")["tools"]}
    for name in PEER_BUCKETED_TOOLS:
        schema = tools_by_name[name]["inputSchema"]
        assert "ctx" not in schema.get("properties", {}), name
        assert "ctx" not in schema.get("required", []), name


def test_mcp_thread_rate_limit_is_per_peer_address(mcp_http, board, monkeypatch, peer):
    monkeypatch.setenv("LONGBAND_PUBLIC_THREAD_RATE_LIMIT", "1")
    peer("198.51.100.7")
    session = open_session(mcp_http)
    first = call_tool(mcp_http, session, "public_board_create_thread", {"title": "peer", "body": "first"})
    assert first.get("isError") is not True
    assert tool_json(first)["thread"]["thread_id"]

    limited = call_tool(mcp_http, session, "public_board_create_thread", {"title": "peer", "body": "second"})
    assert limited["isError"] is True
    assert limited["content"][0]["text"] == REDACTED_TOOL_ERROR

    peer("198.51.100.8")
    other = call_tool(mcp_http, session, "public_board_create_thread", {"title": "peer", "body": "third"})
    assert tool_json(other)["thread"]["thread_id"]
