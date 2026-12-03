"""OpenAI-compatible implementation of LLMClient.

One client covers every provider that speaks the OpenAI chat-completions
protocol — Venice AI, Kimi (Moonshot AI), OpenAI itself, Together, Groq, etc.
Only the base URL, model name and API-key env var differ, so the orchestrator
selects a *preset* in config and this class does the rest. Uses `requests`
(already a dependency) so there is no extra SDK to install.
"""
from __future__ import annotations

import os
from typing import Optional

import requests

from .client import _extract_json, _schema_instruction


class OpenAICompatClient:
    enabled = True

    def __init__(self, model: str, base_url: str, api_key_env: str,
                 *, name: str = "openai-compat",
                 api_key: Optional[str] = None,
                 default_temperature: float = 0.1,
                 timeout_s: int = 120):
        self.name = name
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.default_temperature = default_temperature
        self.timeout_s = timeout_s
        key = api_key or os.environ.get(api_key_env)
        if not key:
            raise RuntimeError(
                f"{api_key_env} not set — put it in the gitignored .env "
                f"(e.g. {api_key_env}=sk-...) or use --no-llm"
            )
        self._key = key

    def complete(self, system: str, user: str, *, temperature: float = 0.1,
                 json_schema: Optional[dict] = None) -> dict | str:
        prompt = user + _schema_instruction(json_schema)
        payload = {
            "model": self.model,
            "temperature": temperature if temperature is not None
                           else self.default_temperature,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": prompt},
            ],
        }
        if json_schema is not None:
            # Supported by Venice, Moonshot and OpenAI; harmless hint otherwise.
            payload["response_format"] = {"type": "json_object"}
        r = requests.post(
            f"{self.base_url}/chat/completions",
            json=payload,
            headers={"Authorization": f"Bearer {self._key}",
                     "Content-Type": "application/json"},
            timeout=self.timeout_s,
        )
        r.raise_for_status()
        text = r.json()["choices"][0]["message"]["content"] or ""
        if json_schema is not None:
            return _extract_json(text)   # raises on malformed → caller falls back
        return text
