"""Anthropic Messages API implementation of LLMClient."""
from __future__ import annotations

import os
from typing import Optional

from .client import _extract_json, _schema_instruction


class AnthropicClient:
    name = "anthropic"
    enabled = True

    def __init__(self, model: str = "claude-opus-4-8",
                 default_temperature: float = 0.1,
                 api_key: Optional[str] = None,
                 max_tokens: int = 2048):
        try:
            import anthropic  # noqa: F401
        except ImportError as e:  # pragma: no cover
            raise RuntimeError(
                "anthropic package not installed; `pip install anthropic` "
                "or set llm.provider: none / use --no-llm"
            ) from e
        import anthropic
        key = api_key or os.environ.get("ANTHROPIC_API_KEY")
        if not key:
            raise RuntimeError("ANTHROPIC_API_KEY not set")
        self._client = anthropic.Anthropic(api_key=key)
        self.model = model
        self.default_temperature = default_temperature
        self.max_tokens = max_tokens
        # The Messages API dropped the top-level `temperature` arg in the 2.x
        # SDK line; only pass it when this installed SDK still accepts it, so
        # the client works across versions without crashing.
        import inspect
        try:
            params = inspect.signature(self._client.messages.create).parameters
            self._supports_temperature = "temperature" in params
        except (ValueError, TypeError):  # pragma: no cover
            self._supports_temperature = False

    def complete(self, system: str, user: str, *, temperature: float = 0.1,
                 json_schema: Optional[dict] = None) -> dict | str:
        prompt = user + _schema_instruction(json_schema)
        kwargs = dict(
            model=self.model,
            max_tokens=self.max_tokens,
            system=system,
            messages=[{"role": "user", "content": prompt}],
        )
        if self._supports_temperature:
            kwargs["temperature"] = (temperature if temperature is not None
                                     else self.default_temperature)
        resp = self._client.messages.create(**kwargs)
        text = "".join(
            block.text for block in resp.content if getattr(block, "type", "") == "text"
        )
        if json_schema is not None:
            return _extract_json(text)   # raises on malformed → caller falls back
        return text
