"""Single LLM abstraction (§7).

All LLM calls in the whole pipeline go through `LLMClient.complete`. The engine
never imports a concrete provider; it is handed a client at construction time.
This is what makes the `--no-llm` ablation a first-class, measurable mode: the
exact same code paths run, only the client differs.
"""
from __future__ import annotations

import json
import random
import re
from typing import Any, Optional, Protocol, runtime_checkable


@runtime_checkable
class LLMClient(Protocol):
    name: str
    enabled: bool

    def complete(
        self,
        system: str,
        user: str,
        *,
        temperature: float = 0.1,
        json_schema: Optional[dict] = None,
    ) -> dict | str:
        """Return parsed JSON (dict) when json_schema is given, else text."""
        ...


# --------------------------------------------------------------------------- #
# Baseline: the ablation client. No network, deterministic given a seed.
# It returns template/random payloads so the *entire* pipeline runs with no LLM.
# --------------------------------------------------------------------------- #
class NoLLMClient:
    name = "none"
    enabled = False

    def __init__(self, seed: int = 1337):
        self.rng = random.Random(seed)

    def complete(self, system: str, user: str, *, temperature: float = 0.1,
                 json_schema: Optional[dict] = None) -> dict | str:
        # The baseline deliberately produces *no* model-derived insight. Each
        # call site treats an empty/neutral answer as "fall back to templates".
        if json_schema is not None:
            return self._empty_for_schema(json_schema)
        return ""

    @staticmethod
    def _empty_for_schema(schema: dict) -> dict:
        props = schema.get("properties", {})
        out: dict[str, Any] = {}
        for key, spec in props.items():
            t = spec.get("type")
            out[key] = [] if t == "array" else ({} if t == "object" else
                        (0 if t in ("integer", "number") else ""))
        return out


# --------------------------------------------------------------------------- #
# Helpers shared by real providers
# --------------------------------------------------------------------------- #
def _extract_json(text: str) -> dict:
    """Best-effort: pull the first JSON object out of a model response.

    §7 principle: validate and reject malformed output rather than trusting it.
    On failure we raise so the caller can fall back to templates.
    """
    text = text.strip()
    if text.startswith("```"):
        text = re.sub(r"^```[a-zA-Z]*\n?", "", text)
        text = re.sub(r"\n?```$", "", text).strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        m = re.search(r"\{.*\}", text, re.DOTALL)
        if m:
            return json.loads(m.group(0))
        raise


def _schema_instruction(json_schema: Optional[dict]) -> str:
    if not json_schema:
        return ""
    return (
        "\n\nReturn ONLY a single JSON object that conforms to this schema, "
        "with no prose, no markdown fences:\n" + json.dumps(json_schema)
    )


def build_client(config: dict, *, seed: int = 1337, force_no_llm: bool = False) -> LLMClient:
    """Factory used by the orchestrator. `force_no_llm` implements `--no-llm`."""
    provider = (config.get("provider") or "none").lower()
    if force_no_llm or provider == "none":
        return NoLLMClient(seed=seed)
    if provider == "anthropic":
        from .anthropic_client import AnthropicClient
        return AnthropicClient(
            model=config.get("model", "claude-opus-4-8"),
            default_temperature=float(config.get("temperature", 0.1)),
        )
    if provider == "ollama":
        from .ollama_client import OllamaClient
        return OllamaClient(
            model=config.get("model", "llama3.1"),
            host=config.get("ollama_host", "http://127.0.0.1:11434"),
            default_temperature=float(config.get("temperature", 0.1)),
        )
    # OpenAI-compatible providers (Venice, Kimi/Moonshot, OpenAI, ...). Each is a
    # preset of (base_url, default model, API-key env var); config may override
    # `base_url`, `model` and `api_key_env`. The key itself lives only in .env.
    OPENAI_COMPAT = {
        "venice":   ("https://api.venice.ai/api/v1", "llama-3.3-70b",   "VENICE_API_KEY"),
        "kimi":     ("https://api.moonshot.ai/v1",   "kimi-k2-0905-preview", "MOONSHOT_API_KEY"),
        "moonshot": ("https://api.moonshot.ai/v1",   "kimi-k2-0905-preview", "MOONSHOT_API_KEY"),
        "openai":   ("https://api.openai.com/v1",    "gpt-4o-mini",     "OPENAI_API_KEY"),
    }
    # `custom` (and a few aliases) is the generic path: no preset, the user
    # supplies base_url + model + api_key_env in config.yaml, so ANY OpenAI-
    # compatible API works without editing this file.
    GENERIC = {"custom", "openai_compat", "openai-compatible", "generic"}
    if provider in OPENAI_COMPAT or provider in GENERIC:
        from .openai_compat_client import OpenAICompatClient
        base_url, default_model, default_key_env = OPENAI_COMPAT.get(
            provider, (None, None, "OPENAI_API_KEY"))
        base_url = config.get("base_url", base_url)
        model = config.get("model", default_model)
        if not base_url or not model:
            raise ValueError(
                f"llm.provider {provider!r} needs llm.base_url and llm.model in "
                "config.yaml (the API URL up to /v1, and the model name)."
            )
        return OpenAICompatClient(
            name=provider,
            model=model,
            base_url=base_url,
            api_key_env=config.get("api_key_env", default_key_env),
            default_temperature=float(config.get("temperature", 0.1)),
            timeout_s=int(config.get("timeout_s", 120)),
        )
    raise ValueError(f"Unknown llm.provider: {provider!r}")
