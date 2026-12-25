from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI

from .http import app as http_app
from .limits import BodyLimit
from .mcp_server import build_mcp_http_app, mcp


mcp_http_app = build_mcp_http_app()
session_manager = mcp.session_manager


@asynccontextmanager
async def lifespan(app: FastAPI):
    async with session_manager.run():
        yield


# The outer app publishes no schema of its own, so /openapi.json reaches the HTTP app.
app = FastAPI(title="Longband Alpha service", lifespan=lifespan, openapi_url=None, docs_url=None, redoc_url=None)
app.add_middleware(BodyLimit)
app.router.routes.extend(mcp_http_app.routes)
app.mount("/", http_app)
