from __future__ import annotations

import logging
import os
from typing import Any

from fastapi import FastAPI
from pydantic import BaseModel, Field

from honeylab.llm.engine import Engine, Request
from honeylab.llm.providers import make_provider

logging.basicConfig(level=logging.INFO)


class HistoryItem(BaseModel):
    command: str = Field(max_length=4000)
    output: str | None = None
    changed_state: bool = False


class ShellRequest(BaseModel):
    command: str = Field(max_length=8000)
    user: str = "root"
    hostname: str = "server"
    cwd: str = "/root"
    listing: list[str] = Field(default_factory=list, max_length=200)
    history: list[HistoryItem] = Field(default_factory=list, max_length=50)


engine = Engine(
    make_provider(fast=True),
    deadline=float(os.environ.get("LLM_DEADLINE_SECONDS", "1.7")),
    daily_limit=int(os.environ.get("LLM_DAILY_LIMIT", "5000")),
)
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


@app.get("/health")
async def health() -> dict[str, Any]:
    return {
        "provider": engine.provider.name if engine.provider else "none",
        "cache_size": len(engine.cache.data),
        "calls_today": engine.calls_today,
    }


@app.post("/v1/shell")
async def shell(body: ShellRequest) -> dict[str, Any]:
    history = [h.model_dump(exclude_none=True) for h in body.history]
    return await engine.respond(Request(**{**body.model_dump(), "history": history}))
