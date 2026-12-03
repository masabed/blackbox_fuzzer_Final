"""Local Ollama implementation of LLMClient (uses the /api/chat HTTP endpoint)."""
from __future__ import annotations

from typing import Optional

import requests

from .client import _extract_json, _schema_instruction


class OllamaClient:
    name = "ollama"
    enabled = True

    def __init__(self, model: str = "llama3.1",
                 host: str = "http://127.0.0.1:11434",
                 default_temperature: float = 0.1,
                 timeout_s: int = 120):
        self.model = model
        self.host = host.rstrip("/")
        self.default_temperature = default_temperature
        self.timeout_s = timeout_s

    def complete(self, system: str, user: str, *, temperature: float = 0.1,
                 json_schema: Optional[dict] = None) -> dict | str:
        prompt = user + _schema_instruction(json_schema)
        payload = {
            "model": self.model,
            "stream": False,
            "options": {"temperature": temperature if temperature is not None
                        else self.default_temperature},
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": prompt},
            ],
        }
        if json_schema is not None:
            payload["format"] = "json"
        r = requests.post(f"{self.host}/api/chat", json=payload, timeout=self.timeout_s)
        r.raise_for_status()
        text = r.json().get("message", {}).get("content", "")
        if json_schema is not None:
            return _extract_json(text)
        return text
