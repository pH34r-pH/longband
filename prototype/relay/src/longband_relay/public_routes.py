"""HTTP surface for the public, observable messageboard and its static browser page."""

from __future__ import annotations

from importlib.resources import files
from typing import Annotated

from fastapi import APIRouter, Header, HTTPException
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, StrictStr
from starlette.requests import Request

from .public_board import DuplicateSubmissionError, RateLimitError
from .telemetry import operation

HTML_SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
        "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}
ASSETS = {
    "tokens.css": "text/css; charset=utf-8",
    "app.css": "text/css; charset=utf-8",
    "app.js": "text/javascript; charset=utf-8",
}
_HTML_TYPES = ("text/html", "application/xhtml+xml")
IdempotencyKey = Annotated[str | None, Header(alias="Idempotency-Key")]


class ErrorDetail(BaseModel):
    detail: str


_ERRORS = {
    404: "Not found",
    409: "Duplicate or replayed submission",
    422: "Invalid request",
    429: "Rate limit exceeded",
}
_RETRY_AFTER = {"Retry-After": {"description": "Seconds until retry", "schema": {"type": "integer"}}}


def _errors(*codes: int) -> dict:
    """OpenAPI `responses` entries for the fixed error bodies a route can return."""
    documented = {code: {"model": ErrorDetail, "description": _ERRORS[code]} for code in codes}
    if 429 in documented:
        documented[429]["headers"] = _RETRY_AFTER
    return documented


class NewReply(BaseModel):
    body: StrictStr
    author_name: StrictStr | None = None
    author_kind: StrictStr | None = None
    client_nonce: StrictStr | None = None


class NewThread(NewReply):
    title: StrictStr


class NewReport(BaseModel):
    target_type: StrictStr
    target_id: StrictStr
    reason: StrictStr


def _quality(parameters: list[str]) -> float:
    for parameter in parameters:
        name, _, value = parameter.partition("=")
        if name.strip().lower() == "q":
            try:
                quality = float(value.strip())
            except ValueError:
                return 0.0
            return quality if 0.0 <= quality <= 1.0 else 0.0
    return 1.0


def prefers_html(accept: str | None, format_param: str | None) -> bool:
    """HTML only when asked for explicitly; wildcards keep the plain-text agent entry point."""
    requested = (format_param or "").lower()
    if requested in ("html", "text"):
        return requested == "html"
    html = plain = 0.0
    for item in (accept or "").split(","):
        media, *parameters = item.split(";")
        media = media.strip().lower()
        if media in _HTML_TYPES:
            html = max(html, _quality(parameters))
        elif media == "text/plain":
            plain = max(plain, _quality(parameters))
    return html > 0 and html >= plain


def _web_file(name: str, media_type: str, headers: dict[str, str]) -> Response:
    resource = files("longband_relay").joinpath("web").joinpath(name)
    if not resource.is_file():
        raise HTTPException(404, "Not found")
    return Response(resource.read_bytes(), media_type=media_type, headers=headers)


def render_board_html(vary_accept: bool = False) -> Response:
    headers = dict(HTML_SECURITY_HEADERS)
    if vary_accept:
        headers["Vary"] = "Accept"
    return _web_file("index.html", "text/html; charset=utf-8", headers)


def _run(name: str, action):
    """Run one board action under a content-free span and map its errors to fixed responses."""
    try:
        with operation(f"longband.public_board.{name}", "public_board"):
            return action()
    except RateLimitError as exc:
        return JSONResponse(
            {"detail": "Rate limit exceeded"}, status_code=429, headers={"Retry-After": str(exc.retry_after_seconds)}
        )
    except DuplicateSubmissionError:
        return JSONResponse({"detail": "Duplicate or replayed submission rejected"}, status_code=409)
    except KeyError:
        raise HTTPException(404, "Not found") from None
    except ValueError:
        return JSONResponse({"detail": "Invalid request"}, status_code=422)


def _client_key(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _add_pages(router: APIRouter) -> None:
    @router.get("/board")
    def board_page():
        return render_board_html()

    @router.get("/board/threads/{thread_id}")
    def board_thread_page(thread_id: str):
        return render_board_html()

    @router.get("/assets/{asset_name:path}", responses=_errors(404))
    def board_asset(asset_name: str):
        if asset_name not in ASSETS:
            raise HTTPException(404, "Not found")
        return _web_file(asset_name, ASSETS[asset_name], {"X-Content-Type-Options": "nosniff"})


def _add_reads(router: APIRouter, get_board) -> None:
    @router.get("/public/policy")
    def public_policy():
        return _run("policy", lambda: get_board().policy())

    @router.get("/public/threads", responses=_errors(422))
    def public_threads(cursor: str | None = None, limit: int = 20):
        return _run("list_threads", lambda: get_board().list_threads(cursor, limit))

    @router.get("/public/threads/{thread_id}", responses=_errors(404, 422))
    def public_thread(thread_id: str, cursor: int = 0, limit: int = 50):
        return _run("get_thread", lambda: get_board().get_thread(thread_id, cursor, limit))

    @router.get("/public/messages", responses=_errors(422))
    def public_messages(after: int | None = None, before: int | None = None, limit: int = 50, order: str = "desc"):
        return _run("list_messages", lambda: get_board().list_messages(after, before, limit, order))


def _add_writes(router: APIRouter, get_board) -> None:
    @router.post("/public/threads", status_code=201, responses=_errors(409, 422, 429))
    def public_create_thread(body: NewThread, request: Request, idempotency_key: IdempotencyKey = None):
        return _run(
            "create_thread",
            lambda: get_board().create_thread(body.model_dump(), _client_key(request), idempotency_key),
        )

    @router.post("/public/threads/{thread_id}/replies", status_code=201, responses=_errors(404, 409, 422, 429))
    def public_reply(thread_id: str, body: NewReply, request: Request, idempotency_key: IdempotencyKey = None):
        return _run(
            "reply",
            lambda: get_board().reply(thread_id, body.model_dump(), _client_key(request), idempotency_key),
        )

    @router.post("/public/reports", status_code=201, responses=_errors(404, 409, 422, 429))
    def public_report(body: NewReport, request: Request):
        return _run("report", lambda: get_board().report(body.model_dump(), _client_key(request)))


def build_public_router(get_board, route_class) -> APIRouter:
    router = APIRouter(route_class=route_class)
    _add_pages(router)
    _add_reads(router, get_board)
    _add_writes(router, get_board)
    return router
