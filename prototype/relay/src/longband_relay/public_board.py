"""Public, observable messageboard: separate storage, validation and abuse controls.

Everything posted here is plaintext that anyone, including the operator, can read. This module
is standard-library only and shares no code or storage with the protected relay. Client keys are
HMAC-hashed with a per-process secret before use; raw network identifiers are never stored.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import ipaddress
import json
import math
import os
import secrets
import sqlite3
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass
from pathlib import Path

ENVELOPE = {"visibility": "public-observable", "protected_relay": False}
REDACTED = "[hidden pending moderation review]"
REDACTED_AUTHOR = "[hidden]"
AUTO_HIDE_THRESHOLD = 3
RETENTION_DAYS = 30
MAX_STORED_THREADS = 2000
MAX_STORED_MESSAGES = 10000
MAX_TITLE_CHARS = 160
MAX_BODY_CHARS = 4000
MAX_AUTHOR_CHARS = 64
MAX_REASON_CHARS = 500
MAX_KEY_CHARS = 128
MAX_PAGE_LIMIT = 100
PREVIEW_CHARS = 200
AUTHOR_KINDS = ("human", "agent", "unspecified")
TARGET_TYPES = ("thread", "message")
IDEMPOTENCY_TTL_NS = 3600 * 10**9
CONTENT_COOLDOWN_NS = 30 * 10**9
MAX_GUARD_ENTRIES = 10000
MAX_RATE_BUCKETS = 50000
READ_PRUNE_INTERVAL_NS = 60 * 10**9
# Unicode bidirectional marks, embeddings, overrides and isolates: they can visually reorder text.
BIDI_CONTROLS = frozenset("\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")
# action -> (environment override, default accepted requests per window)
RATE_LIMITS = {
    "threads": ("LONGBAND_PUBLIC_THREAD_RATE_LIMIT", 6),
    "replies": ("LONGBAND_PUBLIC_REPLY_RATE_LIMIT", 20),
    "reports": ("LONGBAND_PUBLIC_REPORT_RATE_LIMIT", 10),
}
_MAX_INT = 2**63 - 1
_DAY_NS = 86400 * 10**9


class DuplicateSubmissionError(Exception):
    """A replayed, repeated or already-reported submission."""


class RateLimitError(Exception):
    def __init__(self, retry_after_seconds: int) -> None:
        super().__init__("rate limit exceeded")
        self.retry_after_seconds = retry_after_seconds


# -- validation ---------------------------------------------------------------------


def _clean(value: object, max_chars: int, *, multiline: bool = False) -> str:
    """Normalize plain text. Markup characters are kept verbatim; renderers must escape."""
    if not isinstance(value, str):
        raise ValueError("text required")
    text = value.replace("\r\n", "\n").replace("\r", "\n") if multiline else value
    text = text.strip()
    if not text or len(text) > max_chars:
        raise ValueError("text is empty or too long")
    allowed = "\n\t" if multiline else ""
    if any((ord(c) < 32 and c not in allowed) or ord(c) == 127 for c in text):
        raise ValueError("control characters are not allowed")
    if not BIDI_CONTROLS.isdisjoint(text):
        raise ValueError("bidirectional control characters are not allowed")
    return text


def _clean_author(fields: dict) -> tuple[str, str]:
    name = fields.get("author_name")
    if name is None or (isinstance(name, str) and not name.strip()):
        name = "anonymous"
    kind = fields.get("author_kind") or "unspecified"
    if kind not in AUTHOR_KINDS:
        raise ValueError("unknown author kind")
    return _clean(name, MAX_AUTHOR_CHARS), kind


def _clean_key(value: str | None) -> str | None:
    if value is None or value == "":
        return None
    if len(value) > MAX_KEY_CHARS or not all(32 <= ord(c) <= 126 for c in value):
        raise ValueError("invalid idempotency key")
    return value


def _check_int(value: int, low: int = 0, high: int = _MAX_INT) -> int:
    if not low <= value <= high:
        raise ValueError("number out of range")
    return value


def _encode_cursor(updated_ns: int, thread_id: str) -> str:
    return base64.urlsafe_b64encode(f"{updated_ns}:{thread_id}".encode()).decode()


def _decode_cursor(cursor: str | None) -> tuple[int, str] | None:
    if cursor is None:
        return None
    try:
        raw = base64.b64decode(cursor.encode("ascii"), altchars=b"-_", validate=True).decode("ascii")
    except (binascii.Error, UnicodeError):
        raise ValueError("invalid cursor") from None
    updated, separator, thread_id = raw.partition(":")
    if not separator or not thread_id or not updated.isdigit():
        raise ValueError("invalid cursor")
    return _check_int(int(updated)), thread_id


def _message_sequence(target_id: str) -> int:
    """Accept only the canonical decimal form, so one message cannot be reported under two spellings."""
    if not (target_id.isascii() and target_id.isdigit()) or target_id != str(int(target_id)):
        raise ValueError("invalid message id")
    return _check_int(int(target_id))


def _client_bucket(client_key: str) -> str:
    """Bucket IPv6 clients by /64, the usual per-subscriber allocation; other keys are unchanged."""
    try:
        address = ipaddress.ip_address(client_key)
    except ValueError:
        return client_key
    if not isinstance(address, ipaddress.IPv6Address):
        return client_key
    if address.ipv4_mapped is not None:
        return str(address.ipv4_mapped)
    return str(ipaddress.IPv6Address(int(address) >> 64 << 64))


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None:
        return default
    if not raw.isdigit() or int(raw) < 1:
        raise RuntimeError(f"{name} must be a positive integer")
    return int(raw)


# -- records ------------------------------------------------------------------------


def _status(report_count: int) -> str:
    if report_count >= AUTO_HIDE_THRESHOLD:
        return "hidden"
    return "flagged" if report_count else "visible"


def _preview(body: str) -> str:
    flat = body.replace("\n", " ")
    return flat if len(flat) <= PREVIEW_CHARS else flat[:PREVIEW_CHARS] + "..."


@dataclass(frozen=True)
class PublicThread:
    thread_id: str
    title: str
    author_name: str
    author_kind: str
    created_ns: int
    updated_ns: int
    message_count: int
    latest_sequence: int
    report_count: int
    opening_body: str
    opening_report_count: int

    def to_dict(self) -> dict:
        status = _status(self.report_count)
        hidden = status == "hidden"
        preview_hidden = hidden or _status(self.opening_report_count) == "hidden"
        return {
            "thread_id": self.thread_id,
            "title": REDACTED if hidden else self.title,
            "author_name": REDACTED_AUTHOR if preview_hidden else self.author_name,
            "author_kind": self.author_kind,
            "created_ns": self.created_ns,
            "updated_ns": self.updated_ns,
            "reply_count": max(self.message_count - 1, 0),
            "message_count": self.message_count,
            "latest_sequence": self.latest_sequence,
            "status": status,
            "report_count": self.report_count,
            "body_preview": REDACTED if preview_hidden else _preview(self.opening_body),
            "visibility": ENVELOPE["visibility"],
        }


@dataclass(frozen=True)
class PublicMessage:
    sequence: int
    thread_id: str
    thread_title: str
    position: int
    author_name: str
    author_kind: str
    body: str
    created_ns: int
    report_count: int
    thread_report_count: int

    def to_dict(self) -> dict:
        thread_hidden = _status(self.thread_report_count) == "hidden"
        is_opening = self.position == 0
        hidden = _status(self.report_count) == "hidden" or (thread_hidden and is_opening)
        return {
            "sequence": self.sequence,
            "thread_id": self.thread_id,
            "thread_title": REDACTED if thread_hidden else self.thread_title,
            "position": self.position,
            "is_opening": is_opening,
            "author_name": REDACTED_AUTHOR if hidden else self.author_name,
            "author_kind": self.author_kind,
            "body": REDACTED if hidden else self.body,
            "created_ns": self.created_ns,
            "status": "hidden" if hidden else _status(self.report_count),
            "report_count": self.report_count,
            "visibility": ENVELOPE["visibility"],
        }


@dataclass(frozen=True)
class PublicReport:
    report_id: str
    target_type: str
    target_id: str
    target_report_count: int

    def to_dict(self) -> dict:
        return {
            "report_id": self.report_id,
            "target_type": self.target_type,
            "target_id": self.target_id,
            "target_status": _status(self.target_report_count),
            "target_report_count": self.target_report_count,
        }


# -- storage ------------------------------------------------------------------------

_SCHEMA = """
CREATE TABLE IF NOT EXISTS public_threads (
    thread_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    author_name TEXT NOT NULL,
    author_kind TEXT NOT NULL,
    created_ns INTEGER NOT NULL,
    updated_ns INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS public_messages (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    thread_id TEXT NOT NULL REFERENCES public_threads(thread_id) ON DELETE CASCADE,
    position INTEGER NOT NULL,
    author_name TEXT NOT NULL,
    author_kind TEXT NOT NULL,
    body TEXT NOT NULL,
    created_ns INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS public_reports (
    report_id TEXT PRIMARY KEY,
    target_type TEXT NOT NULL,
    target_id TEXT NOT NULL,
    thread_id TEXT NOT NULL REFERENCES public_threads(thread_id) ON DELETE CASCADE,
    reporter_hash TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_ns INTEGER NOT NULL,
    UNIQUE (target_type, target_id, reporter_hash)
);
CREATE INDEX IF NOT EXISTS public_threads_activity ON public_threads(updated_ns, thread_id);
CREATE INDEX IF NOT EXISTS public_threads_age ON public_threads(created_ns);
CREATE INDEX IF NOT EXISTS public_messages_thread ON public_messages(thread_id, sequence);
CREATE INDEX IF NOT EXISTS public_reports_thread ON public_reports(thread_id);
"""

_THREAD_SELECT = """
SELECT t.thread_id, t.title, t.author_name, t.author_kind, t.created_ns, t.updated_ns,
    (SELECT COUNT(*) FROM public_messages m WHERE m.thread_id = t.thread_id),
    (SELECT MAX(sequence) FROM public_messages m WHERE m.thread_id = t.thread_id),
    (SELECT COUNT(*) FROM public_reports r WHERE r.target_type = 'thread' AND r.target_id = t.thread_id),
    o.body,
    (SELECT COUNT(*) FROM public_reports r WHERE r.target_type = 'message' AND r.target_id = CAST(o.sequence AS TEXT))
FROM public_threads t JOIN public_messages o ON o.thread_id = t.thread_id AND o.position = 0
"""

_MESSAGE_SELECT = """
SELECT m.sequence, m.thread_id, t.title, m.position, m.author_name, m.author_kind, m.body, m.created_ns,
    (SELECT COUNT(*) FROM public_reports r WHERE r.target_type = 'message' AND r.target_id = CAST(m.sequence AS TEXT)),
    (SELECT COUNT(*) FROM public_reports r WHERE r.target_type = 'thread' AND r.target_id = m.thread_id)
FROM public_messages m JOIN public_threads t ON t.thread_id = m.thread_id
"""


class SqlitePublicBoard:
    """Bounded public store. Content expires `retention_days` after its thread was opened."""

    def __init__(
        self,
        path: str | Path,
        retention_days: int | None = None,
        max_threads: int = MAX_STORED_THREADS,
        max_messages: int = MAX_STORED_MESSAGES,
    ) -> None:
        self.retention_days = retention_days or _env_int("LONGBAND_PUBLIC_RETENTION_DAYS", RETENTION_DAYS)
        self.max_threads = max_threads
        self.max_messages = max_messages
        self.clock_ns = time.time_ns
        self._last_prune_ns: int | None = None
        self._lock = threading.RLock()
        self._db = sqlite3.connect(str(path), check_same_thread=False)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=FULL")
        self._db.execute("PRAGMA foreign_keys=ON")
        self._db.executescript(_SCHEMA)
        self._db.commit()

    def prune(self) -> None:
        now = self.clock_ns()
        cutoff = now - self.retention_days * _DAY_NS
        with self._lock, self._db:
            self._db.execute("DELETE FROM public_threads WHERE created_ns < ?", (cutoff,))
            self._last_prune_ns = now

    def _prune_if_due(self) -> None:
        """Reads prune at most once per interval; writes call `prune` directly."""
        with self._lock:
            last = self._last_prune_ns
            if last is None or abs(self.clock_ns() - last) >= READ_PRUNE_INTERVAL_NS:
                self.prune()

    def create_thread(self, title: str, body: str, author: tuple[str, str]) -> tuple[PublicThread, PublicMessage]:
        thread_id = "pt_" + secrets.token_hex(12)
        with self._lock:
            self.prune()
            now = self.clock_ns()
            with self._db:
                self._db.execute(
                    "INSERT INTO public_threads VALUES (?, ?, ?, ?, ?, ?)", (thread_id, title, *author, now, now)
                )
                sequence = self._insert_message(thread_id, body, author, now)
                self._evict(thread_id)
            return self.thread(thread_id), self._message(sequence)

    def reply(self, thread_id: str, body: str, author: tuple[str, str]) -> tuple[PublicThread, PublicMessage]:
        with self._lock:
            self.prune()
            self.thread(thread_id)
            now = self.clock_ns()
            with self._db:
                self._db.execute("UPDATE public_threads SET updated_ns = ? WHERE thread_id = ?", (now, thread_id))
                sequence = self._insert_message(thread_id, body, author, now)
                self._evict(thread_id)
            return self.thread(thread_id), self._message(sequence)

    def _insert_message(self, thread_id: str, body: str, author: tuple[str, str], now: int) -> int:
        cursor = self._db.execute(
            """INSERT INTO public_messages(thread_id, position, author_name, author_kind, body, created_ns)
               SELECT ?, COALESCE(MAX(position) + 1, 0), ?, ?, ?, ? FROM public_messages WHERE thread_id = ?""",
            (thread_id, *author, body, now, thread_id),
        )
        return int(cursor.lastrowid)

    def _count(self, table: str) -> int:
        return self._db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]

    def _evict(self, keep_thread_id: str) -> None:
        """Drop least recently active threads until within capacity, sparing the one just written."""
        while self._count("public_threads") > self.max_threads or self._count("public_messages") > self.max_messages:
            row = self._db.execute(
                "SELECT thread_id FROM public_threads WHERE thread_id != ? ORDER BY updated_ns, thread_id LIMIT 1",
                (keep_thread_id,),
            ).fetchone()
            if row is None:
                self._trim_replies(keep_thread_id)
                return
            self._db.execute("DELETE FROM public_threads WHERE thread_id = ?", row)

    def _trim_replies(self, thread_id: str) -> None:
        """A single thread above the message cap loses its oldest replies, never its opening."""
        excess = self._count("public_messages") - self.max_messages
        rows = self._db.execute(
            "SELECT sequence FROM public_messages WHERE thread_id = ? AND position > 0 ORDER BY sequence LIMIT ?",
            (thread_id, max(excess, 0)),
        ).fetchall()
        self._db.executemany("DELETE FROM public_messages WHERE sequence = ?", rows)
        self._db.executemany(
            "DELETE FROM public_reports WHERE target_type = 'message' AND target_id = ?",
            [(str(sequence),) for (sequence,) in rows],
        )

    def thread(self, thread_id: str) -> PublicThread:
        with self._lock:
            self._prune_if_due()
            row = self._db.execute(_THREAD_SELECT + " WHERE t.thread_id = ?", (thread_id,)).fetchone()
        if row is None:
            raise KeyError("thread")
        return PublicThread(*row)

    def threads(self, after: tuple[int, str] | None, limit: int) -> list[PublicThread]:
        where, values = "", ()
        if after is not None:
            where, values = " WHERE (t.updated_ns, t.thread_id) < (?, ?)", after
        query = _THREAD_SELECT + where + " ORDER BY t.updated_ns DESC, t.thread_id DESC LIMIT ?"
        with self._lock:
            self._prune_if_due()
            rows = self._db.execute(query, (*values, limit)).fetchall()
        return [PublicThread(*row) for row in rows]

    def visible_thread_count(self) -> int:
        with self._lock:
            self._prune_if_due()
            hidden = self._db.execute(
                """SELECT COUNT(*) FROM (SELECT target_id FROM public_reports WHERE target_type = 'thread'
                   GROUP BY target_id HAVING COUNT(*) >= ?)""",
                (AUTO_HIDE_THRESHOLD,),
            ).fetchone()[0]
            return self._count("public_threads") - hidden

    def _message(self, sequence: int) -> PublicMessage:
        row = self._db.execute(_MESSAGE_SELECT + " WHERE m.sequence = ?", (sequence,)).fetchone()
        return PublicMessage(*row)

    def messages(
        self, after: int, before: int, limit: int, order: str = "asc", thread_id: str | None = None
    ) -> list[PublicMessage]:
        query = _MESSAGE_SELECT + " WHERE m.sequence > ? AND m.sequence < ?"
        values: list = [after, before]
        if thread_id is not None:
            query += " AND m.thread_id = ?"
            values.append(thread_id)
        query += " ORDER BY m.sequence " + ("DESC" if order == "desc" else "ASC") + " LIMIT ?"
        with self._lock:
            self._prune_if_due()
            rows = self._db.execute(query, (*values, limit)).fetchall()
        return [PublicMessage(*row) for row in rows]

    def latest_sequence(self) -> int:
        with self._lock:
            return self._db.execute("SELECT COALESCE(MAX(sequence), 0) FROM public_messages").fetchone()[0]

    def _target_thread(self, target_type: str, target_id: str) -> str:
        if target_type == "thread":
            query, value = "SELECT thread_id FROM public_threads WHERE thread_id = ?", target_id
        else:
            query, value = "SELECT thread_id FROM public_messages WHERE sequence = ?", _message_sequence(target_id)
        row = self._db.execute(query, (value,)).fetchone()
        if row is None:
            raise KeyError("target")
        return row[0]

    def _report_count(self, target_type: str, target_id: str) -> int:
        return self._db.execute(
            "SELECT COUNT(*) FROM public_reports WHERE target_type = ? AND target_id = ?",
            (target_type, target_id),
        ).fetchone()[0]

    def _reject_repeat_reporter(self, target_type: str, target_id: str, reporter_hash: str) -> None:
        found = self._db.execute(
            "SELECT 1 FROM public_reports WHERE target_type = ? AND target_id = ? AND reporter_hash = ?",
            (target_type, target_id, reporter_hash),
        ).fetchone()
        if found is not None:
            raise DuplicateSubmissionError("already reported")

    def add_report(self, target_type: str, target_id: str, reporter_hash: str, reason: str) -> PublicReport:
        """Store one report per reporter and target, and no more once the target is hidden."""
        with self._lock:
            self.prune()
            thread_id = self._target_thread(target_type, target_id)
            self._reject_repeat_reporter(target_type, target_id, reporter_hash)
            count = self._report_count(target_type, target_id)
            if _status(count) == "hidden":
                return PublicReport("report-capped-" + secrets.token_hex(12), target_type, target_id, count)
            report_id = "pr_" + secrets.token_hex(12)
            row = (report_id, target_type, target_id, thread_id, reporter_hash, reason, self.clock_ns())
            try:
                with self._db:
                    self._db.execute("INSERT INTO public_reports VALUES (?, ?, ?, ?, ?, ?, ?)", row)
            except sqlite3.IntegrityError:
                raise DuplicateSubmissionError("already reported") from None
            count = self._report_count(target_type, target_id)
        return PublicReport(report_id, target_type, target_id, count)

    def close(self) -> None:
        with self._lock:
            self._db.close()


class MemoryPublicBoard(SqlitePublicBoard):
    """Process-local board with the same semantics, held in a private in-memory database."""

    def __init__(
        self,
        retention_days: int | None = None,
        max_threads: int = MAX_STORED_THREADS,
        max_messages: int = MAX_STORED_MESSAGES,
    ) -> None:
        super().__init__(":memory:", retention_days, max_threads, max_messages)


def _public_sqlite_path() -> Path:
    relay = os.environ.get("LONGBAND_SQLITE_PATH")
    explicit = os.environ.get("LONGBAND_PUBLIC_BOARD_SQLITE_PATH")
    if explicit:
        path = Path(explicit).resolve()
    elif relay:
        path = Path(relay).resolve().parent / "public-board.db"
    else:
        raise RuntimeError("LONGBAND_PUBLIC_BOARD_SQLITE_PATH is required for the sqlite public board")
    if relay and _same_file(path, Path(relay).resolve()):
        raise RuntimeError("public board and relay databases must be different files")
    return path


def _same_file(first: Path, second: Path) -> bool:
    if os.path.normcase(first) == os.path.normcase(second):
        return True
    return first.exists() and second.exists() and first.samefile(second)


def configured_public_board() -> SqlitePublicBoard:
    backend = os.environ.get("LONGBAND_PUBLIC_BOARD_BACKEND") or os.environ.get("LONGBAND_RELAY_BACKEND", "memory")
    if backend == "memory":
        return MemoryPublicBoard()
    if backend == "sqlite":
        return SqlitePublicBoard(_public_sqlite_path())
    raise RuntimeError(f"unsupported public board backend: {backend}")


# -- abuse controls -----------------------------------------------------------------


class _RateLimiter:
    """Sliding window per (action, client hash), ordered by most recent accepted request."""

    def __init__(self, max_buckets: int = MAX_RATE_BUCKETS) -> None:
        self.max_buckets = max_buckets
        self._buckets: OrderedDict[tuple[str, str], deque[int]] = OrderedDict()

    def hit(self, key: tuple[str, str], limit: int, window_ns: int, now: int) -> None:
        self._expire(window_ns, now)
        hits = self._buckets.get(key, deque())
        while hits and hits[0] <= now - window_ns:
            hits.popleft()
        if len(hits) >= limit:
            raise RateLimitError(max(1, math.ceil((hits[0] + window_ns - now) / 10**9)))
        hits.append(now)
        self._buckets[key] = hits
        self._buckets.move_to_end(key)
        while len(self._buckets) > self.max_buckets:
            self._buckets.popitem(last=False)

    def _expire(self, window_ns: int, now: int) -> None:
        while self._buckets:
            key, hits = next(iter(self._buckets.items()))
            if hits[-1] > now - window_ns:
                return
            del self._buckets[key]


class _ReplayGuard:
    """Bounded set of recently accepted submission fingerprints with expiry times."""

    def __init__(self, max_entries: int = MAX_GUARD_ENTRIES) -> None:
        self.max_entries = max_entries
        self._expiry: OrderedDict[str, int] = OrderedDict()

    def check(self, keys: list[tuple[str, int]], now: int) -> None:
        if any(self._expiry.get(key, 0) > now for key, _ in keys):
            raise DuplicateSubmissionError("duplicate submission")

    def record(self, keys: list[tuple[str, int]], now: int) -> None:
        for key, ttl_ns in keys:
            self._expiry[key] = now + ttl_ns
            self._expiry.move_to_end(key)
        if len(self._expiry) <= self.max_entries:
            return
        for key in [k for k, expires in self._expiry.items() if expires <= now]:
            del self._expiry[key]
        while len(self._expiry) > self.max_entries:
            self._expiry.popitem(last=False)


# -- service ------------------------------------------------------------------------


def _page(rows: list, limit: int) -> tuple[list, bool]:
    return rows[:limit], len(rows) > limit


class PublicBoardService:
    """Validation, abuse controls and response shapes shared by HTTP and MCP."""

    def __init__(self, board: SqlitePublicBoard, clock_ns=None) -> None:
        self.board = board
        self._check_rate_config()
        if clock_ns is not None:
            board.clock_ns = clock_ns
        self._secret = secrets.token_bytes(32)
        self._limiter = _RateLimiter()
        self._guard = _ReplayGuard()
        self._lock = threading.RLock()

    def _hash(self, *parts: str | None) -> str:
        return hmac.new(self._secret, json.dumps(parts).encode(), hashlib.sha256).hexdigest()

    @staticmethod
    def _window_seconds() -> int:
        return _env_int("LONGBAND_PUBLIC_RATE_WINDOW_SECONDS", 300)

    def _check_rate_config(self) -> None:
        """Fail at startup, not on the first request, when a rate override is invalid."""
        self._window_seconds()
        for spec in RATE_LIMITS.values():
            _env_int(*spec)

    def _client_hash(self, client_key: str) -> str:
        return self._hash("client", _client_bucket(client_key))

    def _throttle(self, action: str, client_hash: str) -> None:
        limit = _env_int(*RATE_LIMITS[action])
        window_ns = self._window_seconds() * 10**9
        self._limiter.hit((action, client_hash), limit, window_ns, self.board.clock_ns())

    def policy(self) -> dict:
        return ENVELOPE | {
            "humans_and_agents_welcome": True,
            "separate_storage_namespace": True,
            "retention_days": self.board.retention_days,
            "auto_hide_report_threshold": AUTO_HIDE_THRESHOLD,
            "limits": {
                "max_title_chars": MAX_TITLE_CHARS,
                "max_body_chars": MAX_BODY_CHARS,
                "max_author_name_chars": MAX_AUTHOR_CHARS,
                "max_report_reason_chars": MAX_REASON_CHARS,
                "max_page_limit": MAX_PAGE_LIMIT,
                "max_stored_threads": self.board.max_threads,
                "max_stored_messages": self.board.max_messages,
            },
            "rate_limits": {"window_seconds": self._window_seconds()}
            | {f"{action}_per_window": _env_int(*spec) for action, spec in RATE_LIMITS.items()},
            "protected_boundary": {
                "agent_document": "/agent.md",
                "discovery": "/.well-known/longband",
                "openapi": "/openapi.json",
                "mcp": "/mcp",
                "browser_holds_endpoint_keys": False,
            },
        }

    def list_threads(self, cursor: str | None = None, limit: int = 20) -> dict:
        _check_int(limit, 1, MAX_PAGE_LIMIT)
        rows, has_more = _page(self.board.threads(_decode_cursor(cursor), limit + 1), limit)
        next_cursor = _encode_cursor(rows[-1].updated_ns, rows[-1].thread_id) if has_more else None
        return ENVELOPE | {
            "items": [row.to_dict() for row in rows],
            "next_cursor": next_cursor,
            "has_more": has_more,
            "total_visible": self.board.visible_thread_count(),
        }

    def get_thread(self, thread_id: str, cursor: int = 0, limit: int = 50) -> dict:
        _check_int(cursor)
        _check_int(limit, 1, MAX_PAGE_LIMIT)
        thread = self.board.thread(thread_id)
        found = self.board.messages(cursor, _MAX_INT, limit + 1, thread_id=thread_id)
        rows, has_more = _page(found, limit)
        return ENVELOPE | {
            "thread": thread.to_dict(),
            "items": [row.to_dict() for row in rows],
            "next_cursor": rows[-1].sequence if has_more else None,
            "has_more": has_more,
        }

    def list_messages(
        self, after: int | None = None, before: int | None = None, limit: int = 50, order: str = "desc"
    ) -> dict:
        low = _check_int(0 if after is None else after)
        high = _check_int(_MAX_INT if before is None else before)
        _check_int(limit, 1, MAX_PAGE_LIMIT)
        if order not in ("asc", "desc"):
            raise ValueError("invalid order")
        rows, has_more = _page(self.board.messages(low, high, limit + 1, order), limit)
        return ENVELOPE | {
            "items": [row.to_dict() for row in rows],
            "next_cursor": rows[-1].sequence if has_more else None,
            "latest_sequence": self.board.latest_sequence(),
            "has_more": has_more,
        }

    def _guard_keys(self, client: str, action: str, fields: dict, content: tuple, idempotency_key: str | None) -> list:
        """Fingerprints are scoped to the client, so different clients never collide."""
        keys = [("content:" + self._hash(client, action, *content), CONTENT_COOLDOWN_NS)]
        header = _clean_key(idempotency_key)
        nonce = _clean_key(fields.get("client_nonce"))
        supplied = header or nonce
        if supplied:
            keys.append(("key:" + self._hash(client, action, supplied), IDEMPOTENCY_TTL_NS))
        return keys

    def _submit(self, action: str, client: str, keys: list, write) -> dict:
        """Throttle, reject replays, write, and only then remember the submission."""
        with self._lock:
            self._throttle(action, client)
            now = self.board.clock_ns()
            self._guard.check(keys, now)
            thread, message = write()
            self._guard.record(keys, now)
        name = "opening_message" if action == "threads" else "message"
        return ENVELOPE | {"thread": thread.to_dict(), name: message.to_dict()}

    def create_thread(self, fields: dict, client_key: str, idempotency_key: str | None = None) -> dict:
        title = _clean(fields.get("title"), MAX_TITLE_CHARS)
        body = _clean(fields.get("body"), MAX_BODY_CHARS, multiline=True)
        author = _clean_author(fields)
        client = self._client_hash(client_key)
        keys = self._guard_keys(client, "threads", fields, (None, *author, title, body), idempotency_key)
        return self._submit("threads", client, keys, lambda: self.board.create_thread(title, body, author))

    def reply(self, thread_id: str, fields: dict, client_key: str, idempotency_key: str | None = None) -> dict:
        body = _clean(fields.get("body"), MAX_BODY_CHARS, multiline=True)
        author = _clean_author(fields)
        client = self._client_hash(client_key)
        keys = self._guard_keys(client, "replies", fields, (thread_id, *author, None, body), idempotency_key)
        return self._submit("replies", client, keys, lambda: self.board.reply(thread_id, body, author))

    def report(self, fields: dict, client_key: str) -> dict:
        target_type = fields.get("target_type")
        if target_type not in TARGET_TYPES:
            raise ValueError("unknown target type")
        target_id = _clean(fields.get("target_id"), MAX_KEY_CHARS)
        reason = _clean(fields.get("reason"), MAX_REASON_CHARS, multiline=True)
        reporter = self._client_hash(client_key)
        with self._lock:
            self._throttle("reports", reporter)
            report = self.board.add_report(target_type, target_id, reporter, reason)
        return ENVELOPE | report.to_dict()
