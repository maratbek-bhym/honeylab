from __future__ import annotations

import json
import os
from typing import Any, Protocol


class LLMError(Exception):
    pass


class Provider(Protocol):
    name: str

    async def complete_json(
        self, system: str, user: str, schema: dict[str, Any], max_tokens: int
    ) -> dict[str, Any]: ...


class AnthropicProvider:
    def __init__(self, model: str, timeout: float, *, fast: bool) -> None:
        import anthropic

        self._sdk = anthropic
        self.name = f"anthropic:{model}"
        self.model = model
        self.fast = fast
        self.client = anthropic.AsyncAnthropic(timeout=timeout, max_retries=0 if fast else 3)

    async def complete_json(
        self, system: str, user: str, schema: dict[str, Any], max_tokens: int
    ) -> dict[str, Any]:
        output_config: dict[str, Any] = {"format": {"type": "json_schema", "schema": schema}}
        args: dict[str, Any] = {
            "model": self.model,
            "max_tokens": max_tokens,
            "system": system,
            "messages": [{"role": "user", "content": user}],
        }
        try:
            if self.fast:
                output_config["effort"] = "low"
                response = await self.client.messages.create(
                    **args, output_config=output_config, thinking={"type": "disabled"}
                )
            else:
                response = await self.client.beta.messages.create(
                    **args,
                    output_config=output_config,
                    betas=["server-side-fallback-2026-07-01"],
                    fallbacks="default",
                )
        except self._sdk.APITimeoutError as e:
            raise LLMError("timeout") from e
        except self._sdk.RateLimitError as e:
            raise LLMError("rate_limit") from e
        except self._sdk.APIStatusError as e:
            raise LLMError(f"http_{e.status_code}") from e
        except self._sdk.APIConnectionError as e:
            raise LLMError("connection") from e
        if response.stop_reason != "end_turn":
            raise LLMError(str(response.stop_reason))
        text = next((b.text for b in response.content if b.type == "text"), "")
        return _loads(text)


class OllamaProvider:
    def __init__(self, model: str, timeout: float, url: str) -> None:
        import httpx

        self._httpx = httpx
        self.name = f"ollama:{model}"
        self.model = model
        self.client = httpx.AsyncClient(base_url=url, timeout=timeout)

    async def complete_json(
        self, system: str, user: str, schema: dict[str, Any], max_tokens: int
    ) -> dict[str, Any]:
        try:
            response = await self.client.post(
                "/api/chat",
                json={
                    "model": self.model,
                    "stream": False,
                    "think": False,
                    "format": schema,
                    "keep_alive": "24h",
                    "options": {"temperature": 0, "seed": 42, "num_predict": max_tokens},
                    "messages": [
                        {"role": "system", "content": system},
                        {"role": "user", "content": user},
                    ],
                },
            )
            response.raise_for_status()
        except self._httpx.HTTPError as e:
            raise LLMError(type(e).__name__) from e
        return _loads(response.json()["message"]["content"])


def _loads(text: str) -> dict[str, Any]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as e:
        raise LLMError("bad_json") from e
    if not isinstance(data, dict):
        raise LLMError("bad_json")
    return data


def make_provider(*, fast: bool) -> Provider | None:
    kind = os.environ.get("LLM_PROVIDER", "none").strip().lower()
    timeout = 20.0 if fast else 300.0
    if kind == "anthropic":
        if fast:
            model = os.environ.get("LLM_MODEL") or "claude-haiku-5-5"
        else:
            model = os.environ.get("ATTACK_LLM_MODEL") or "claude-opus-5-5"
        return AnthropicProvider(model, timeout, fast=fast)
    if kind == "ollama":
        model = os.environ.get("LLM_MODEL") or "qwen2.5-coder:1.5b"
        if not fast:
            model = os.environ.get("ATTACK_LLM_MODEL") or model
        return OllamaProvider(model, timeout, os.environ.get("OLLAMA_URL", "http://ollama:11434"))
    if kind in ("", "none"):
        return None
    raise ValueError(f"LLM_PROVIDER={kind!r}: нужно anthropic, ollama или none")
