from __future__ import annotations

import asyncio
import json
import os
import re
import time
from dataclasses import dataclass, field
from typing import Any, AsyncIterator, Callable, Coroutine, Dict, List, Optional, Tuple

import aiohttp


class BudgetExceededError(Exception):
    """Raised when an engagement or stage exceeds its configured USD budget cap."""


class ProviderNotConfiguredError(RuntimeError):
    """Raised when a configured LLM provider lacks credentials in Vault/.env or is unreachable."""


SUPPORTED_PROVIDERS: Dict[str, Dict[str, Any]] = {
    "anthropic": {
        "label": "Anthropic",
        "default_model": "claude-3-7-sonnet-latest",
        "models": ["claude-3-7-sonnet-latest", "claude-3-5-sonnet-latest", "claude-3-5-haiku-latest"],
        "env_var": "ANTHROPIC_API_KEY",
        "base_url": "https://api.anthropic.com/v1/messages",
        "price_per_1m_input": 3.0,
        "price_per_1m_output": 15.0,
    },
    "gemini": {
        "label": "Google Gemini",
        "default_model": "gemini-2.5-pro",
        "models": ["gemini-2.5-pro", "gemini-2.5-flash"],
        "env_var": "GEMINI_API_KEY",
        "base_url": "https://generativelanguage.googleapis.com/v1beta/models",
        "price_per_1m_input": 1.25,
        "price_per_1m_output": 10.0,
    },
    "openai": {
        "label": "OpenAI",
        "default_model": "gpt-4.1",
        "models": ["gpt-4.1", "gpt-4.1-mini", "o3-mini"],
        "env_var": "OPENAI_API_KEY",
        "base_url": "https://api.openai.com/v1/chat/completions",
        "price_per_1m_input": 2.0,
        "price_per_1m_output": 8.0,
    },
    "deepseek": {
        "label": "DeepSeek",
        "default_model": "deepseek-chat",
        "models": ["deepseek-chat", "deepseek-reasoner"],
        "env_var": "DEEPSEEK_API_KEY",
        "base_url": "https://api.deepseek.com/v1/chat/completions",
        "price_per_1m_input": 0.27,
        "price_per_1m_output": 1.10,
    },
    "openrouter": {
        "label": "OpenRouter",
        "default_model": "anthropic/claude-3.7-sonnet",
        "models": [
            "anthropic/claude-3.7-sonnet",
            "google/gemini-2.5-pro",
            "openai/gpt-4.1",
            "deepseek/deepseek-r1",
        ],
        "env_var": "OPENROUTER_API_KEY",
        "base_url": "https://openrouter.ai/api/v1/chat/completions",
        "price_per_1m_input": 2.5,
        "price_per_1m_output": 10.0,
    },
    "ollama": {
        "label": "Ollama",
        "default_model": "qwen2.5:14b",
        "models": ["qwen2.5:14b", "llama3.3:70b", "deepseek-r1:14b"],
        "env_var": "OLLAMA_BASE_URL",
        "base_url": "http://host.docker.internal:11434",
        "price_per_1m_input": 0.0,
        "price_per_1m_output": 0.0,
    },
}

STAGE_ROLES: List[str] = [
    "coordinator",
    "recon",
    "auth_mapper",
    "wave_hunter",
    "replay_validator",
    "critic",
    "reporter",
]

DEFAULT_STAGE_MATRIX: Dict[str, Dict[str, Any]] = {
    "coordinator": {
        "provider": "anthropic",
        "model_name": "claude-3-7-sonnet-latest",
        "temperature": 0.2,
        "max_tokens": 4096,
        "budget_cap_usd": 5.0,
        "custom_objective": "Coordinate disjoint Step 1 wave coverage and prioritize high-EV access control joints.",
    },
    "recon": {
        "provider": "gemini",
        "model_name": "gemini-2.5-flash",
        "temperature": 0.1,
        "max_tokens": 4096,
        "budget_cap_usd": 3.0,
        "custom_objective": "Map authenticated and anonymous routes, API schemas, and JS-extracted endpoints.",
    },
    "auth_mapper": {
        "provider": "openai",
        "model_name": "gpt-4.1-mini",
        "temperature": 0.1,
        "max_tokens": 3072,
        "budget_cap_usd": 3.0,
        "custom_objective": "Build Actor A vs Actor B authorization matrix strictly using authorized test accounts.",
    },
    "wave_hunter": {
        "provider": "anthropic",
        "model_name": "claude-3-7-sonnet-latest",
        "temperature": 0.3,
        "max_tokens": 4096,
        "budget_cap_usd": 8.0,
        "custom_objective": "Analyze assigned surface slices for BOLA/IDOR, tenant isolation, and business logic flaws.",
    },
    "replay_validator": {
        "provider": "openai",
        "model_name": "gpt-4.1",
        "temperature": 0.0,
        "max_tokens": 3072,
        "budget_cap_usd": 4.0,
        "custom_objective": "Independently verify hunt observations in a clean context and record distinct replay evidence.",
    },
    "critic": {
        "provider": "gemini",
        "model_name": "gemini-2.5-pro",
        "temperature": 0.0,
        "max_tokens": 3072,
        "budget_cap_usd": 3.0,
        "custom_objective": "Adversarially audit hunt + replay observations; issue SURVIVES only with irrefutable proof.",
    },
    "reporter": {
        "provider": "deepseek",
        "model_name": "deepseek-chat",
        "temperature": 0.2,
        "max_tokens": 4096,
        "budget_cap_usd": 2.0,
        "custom_objective": "Draft concise, triager-ready security reports with reproducible evidence and remediation.",
    },
}


@dataclass
class StageRoutingConfig:
    stage_role: str
    provider: str = "anthropic"
    model_name: str = "claude-3-7-sonnet-latest"
    temperature: float = 0.2
    max_tokens: int = 4096
    budget_cap_usd: float = 5.0
    custom_objective: str = ""
    enabled: bool = True


@dataclass
class LLMRequest:
    stage_role: str
    system_prompt: str
    user_prompt: str
    engagement_id: str = ""
    engagement_objective: str = ""
    stage_config: Optional[StageRoutingConfig] = None
    api_key: Optional[str] = None
    base_url: Optional[str] = None
    spent_usd: float = 0.0
    engagement_budget_usd: float = 25.0
    stage_spent_usd: float = 0.0


@dataclass
class LLMResponse:
    provider: str
    model_name: str
    stage_role: str
    content: str
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int
    cost_usd: float
    latency_ms: float
    injected_objectives: List[str] = field(default_factory=list)
    parsed_json: Optional[Dict[str, Any]] = None


JSON_FENCE_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL)


def parse_structured_json(text: str) -> Optional[Dict[str, Any]]:
    """Extract a structured JSON object from raw LLM output or fenced ```json blocks."""
    raw = (text or "").strip()
    if not raw:
        return None
    try:
        obj = json.loads(raw)
        if isinstance(obj, dict):
            return obj
    except Exception:
        pass
    m = JSON_FENCE_RE.search(raw)
    if m:
        try:
            obj = json.loads(m.group(1))
            if isinstance(obj, dict):
                return obj
        except Exception:
            pass
    start = raw.find("{")
    end = raw.rfind("}")
    if start != -1 and end > start:
        try:
            obj = json.loads(raw[start : end + 1])
            if isinstance(obj, dict):
                return obj
        except Exception:
            pass
    return None


TransportCallable = Callable[
    [StageRoutingConfig, str, str, str, str],
    Coroutine[Any, Any, Tuple[str, int, int]],
]


class HybridLLMRouter:
    """Fail-closed async LLM router across Anthropic, Gemini, OpenAI, DeepSeek, OpenRouter, and Ollama."""

    def __init__(
        self,
        timeout_seconds: float = 45.0,
        transport: Optional[TransportCallable] = None,
    ) -> None:
        self.timeout_seconds = timeout_seconds
        self._transport = transport
        # Cap concurrent OpenRouter requests to 2 max to prevent 402 in_flight_budget_exhausted
        self._openrouter_sem: Optional[asyncio.Semaphore] = None
        self._openrouter_sem_loop: Optional[asyncio.AbstractEventLoop] = None

    def _get_openrouter_semaphore(self) -> asyncio.Semaphore:
        loop = asyncio.get_running_loop()
        if self._openrouter_sem is None or self._openrouter_sem_loop is not loop:
            self._openrouter_sem = asyncio.Semaphore(2)
            self._openrouter_sem_loop = loop
        return self._openrouter_sem

    def set_transport(self, transport: Optional[TransportCallable]) -> None:
        """Explicit transport hook for unit tests (never populated in production)."""
        self._transport = transport

    def resolve_stage_config(
        self,
        stage_role: str,
        override: Optional[StageRoutingConfig] = None,
    ) -> StageRoutingConfig:
        if override is not None:
            return override
        defaults = DEFAULT_STAGE_MATRIX.get(stage_role, DEFAULT_STAGE_MATRIX["coordinator"])
        return StageRoutingConfig(
            stage_role=stage_role,
            provider=defaults["provider"],
            model_name=defaults["model_name"],
            temperature=defaults["temperature"],
            max_tokens=defaults["max_tokens"],
            budget_cap_usd=defaults["budget_cap_usd"],
            custom_objective=defaults["custom_objective"],
        )

    @staticmethod
    def estimate_cost_usd(provider: str, prompt_tokens: int, completion_tokens: int) -> float:
        meta = SUPPORTED_PROVIDERS.get(provider, SUPPORTED_PROVIDERS["openai"])
        in_cost = (prompt_tokens / 1_000_000.0) * float(meta["price_per_1m_input"])
        out_cost = (completion_tokens / 1_000_000.0) * float(meta["price_per_1m_output"])
        return round(in_cost + out_cost, 6)

    @staticmethod
    def build_system_prompt(
        base_system_prompt: str,
        engagement_objective: str = "",
        stage_objective: str = "",
    ) -> Tuple[str, List[str]]:
        """Inject operator-controlled global and stage custom objectives into the prompt context."""
        objectives: List[str] = []
        blocks = [base_system_prompt.strip()]
        if engagement_objective and engagement_objective.strip():
            obj = engagement_objective.strip()
            objectives.append(obj)
            blocks.append(f"\n[OPERATOR CUSTOM OBJECTIVE - GLOBAL]\n{obj}")
        if stage_objective and stage_objective.strip():
            sobj = stage_objective.strip()
            if sobj not in objectives:
                objectives.append(sobj)
            blocks.append(f"\n[OPERATOR CUSTOM OBJECTIVE - STAGE]\n{sobj}")
        return "\n".join(blocks).strip(), objectives

    def _resolve_credentials(
        self, provider: str, explicit_key: Optional[str], explicit_url: Optional[str]
    ) -> Tuple[str, str]:
        if provider not in SUPPORTED_PROVIDERS:
            raise ProviderNotConfiguredError(f"Unsupported LLM provider '{provider}'")
        meta = SUPPORTED_PROVIDERS[provider]
        env_val = os.getenv(meta["env_var"], "").strip()
        if provider == "ollama":
            url = (explicit_url or explicit_key or env_val or meta["base_url"]).strip()
            return "", url.rstrip("/")
        api_key = (explicit_key or env_val).strip()
        base_url = (explicit_url or meta["base_url"]).strip()
        return api_key, base_url

    async def complete(self, req: LLMRequest) -> LLMResponse:
        cfg = self.resolve_stage_config(req.stage_role, req.stage_config)
        if not cfg.enabled:
            raise ValueError(f"Stage role '{cfg.stage_role}' is disabled in routing matrix")

        if req.engagement_budget_usd > 0 and req.spent_usd >= req.engagement_budget_usd:
            raise BudgetExceededError(
                f"Engagement budget exceeded (${req.spent_usd:.4f} >= ${req.engagement_budget_usd:.4f})"
            )
        if cfg.budget_cap_usd > 0 and req.stage_spent_usd >= cfg.budget_cap_usd:
            raise BudgetExceededError(
                f"Stage '{cfg.stage_role}' budget exceeded (${req.stage_spent_usd:.4f} >= ${cfg.budget_cap_usd:.4f})"
            )

        system_prompt, injected = self.build_system_prompt(
            req.system_prompt,
            engagement_objective=req.engagement_objective,
            stage_objective=cfg.custom_objective,
        )
        api_key, base_url = self._resolve_credentials(cfg.provider, req.api_key, req.base_url)

        started = time.perf_counter()

        if self._transport is not None:
            content, in_tok, out_tok = await self._transport(
                cfg, system_prompt, req.user_prompt, api_key, base_url
            )
        else:
            meta = SUPPORTED_PROVIDERS[cfg.provider]
            if cfg.provider != "ollama" and not api_key:
                raise ProviderNotConfiguredError(
                    f"{meta['label']} API key is not configured in Vault or .env ({meta['env_var']})"
                )

            if cfg.provider == "anthropic":
                content, in_tok, out_tok = await self._call_anthropic(
                    base_url, api_key, cfg, system_prompt, req.user_prompt
                )
            elif cfg.provider == "gemini":
                content, in_tok, out_tok = await self._call_gemini(
                    base_url, api_key, cfg, system_prompt, req.user_prompt
                )
            elif cfg.provider == "ollama":
                try:
                    content, in_tok, out_tok = await self._call_ollama(
                        base_url, cfg, system_prompt, req.user_prompt
                    )
                except Exception as exc:
                    raise ProviderNotConfiguredError(
                        f"Ollama endpoint '{base_url}' is unreachable or returned an error: {exc}"
                    ) from exc
            else:
                if cfg.provider == "openrouter":
                    async with self._get_openrouter_semaphore():
                        content, in_tok, out_tok = await self._call_openrouter_with_retry(
                            base_url, api_key, cfg, system_prompt, req.user_prompt
                        )
                else:
                    content, in_tok, out_tok = await self._call_openai_compat(
                        base_url, api_key, cfg, system_prompt, req.user_prompt
                    )

        latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
        total_tok = in_tok + out_tok
        cost = self.estimate_cost_usd(cfg.provider, in_tok, out_tok)
        return LLMResponse(
            provider=cfg.provider,
            model_name=cfg.model_name,
            stage_role=cfg.stage_role,
            content=content,
            prompt_tokens=in_tok,
            completion_tokens=out_tok,
            total_tokens=total_tok,
            cost_usd=cost,
            latency_ms=latency_ms,
            injected_objectives=injected,
            parsed_json=parse_structured_json(content),
        )

    async def complete_json(self, req: LLMRequest) -> Tuple[Dict[str, Any], LLMResponse]:
        """Run an LLM completion and parse a structured JSON action/verdict dictionary."""
        resp = await self.complete(req)
        parsed = resp.parsed_json if resp.parsed_json is not None else {}
        return parsed, resp

    async def stream(self, req: LLMRequest) -> AsyncIterator[Dict[str, Any]]:
        """Stream live text deltas across Anthropic, Gemini, OpenAI-compatible, OpenRouter, DeepSeek, and Ollama.

        Yields dicts:
          - {"type": "delta", "text": "..."}
          - {"type": "done", "response": LLMResponse}
        """
        cfg = self.resolve_stage_config(req.stage_role, req.stage_config)
        if not cfg.enabled:
            raise ValueError(f"Stage role '{cfg.stage_role}' is disabled in routing matrix")
        if req.engagement_budget_usd > 0 and req.spent_usd >= req.engagement_budget_usd:
            raise BudgetExceededError(
                f"Engagement budget exceeded (${req.spent_usd:.4f} >= ${req.engagement_budget_usd:.4f})"
            )
        if cfg.budget_cap_usd > 0 and req.stage_spent_usd >= cfg.budget_cap_usd:
            raise BudgetExceededError(
                f"Stage '{cfg.stage_role}' budget exceeded (${req.stage_spent_usd:.4f} >= ${cfg.budget_cap_usd:.4f})"
            )

        system_prompt, injected = self.build_system_prompt(
            req.system_prompt,
            engagement_objective=req.engagement_objective,
            stage_objective=cfg.custom_objective,
        )
        api_key, base_url = self._resolve_credentials(cfg.provider, req.api_key, req.base_url)
        started = time.perf_counter()

        chunks: List[str] = []
        in_tok = 0
        out_tok = 0

        if self._transport is not None:
            content, in_tok, out_tok = await self._transport(
                cfg, system_prompt, req.user_prompt, api_key, base_url
            )
            step = max(1, len(content) // 4) if len(content) > 12 else max(1, len(content))
            for i in range(0, len(content), step):
                piece = content[i : i + step]
                chunks.append(piece)
                yield {"type": "delta", "text": piece}
        else:
            meta = SUPPORTED_PROVIDERS[cfg.provider]
            if cfg.provider != "ollama" and not api_key:
                raise ProviderNotConfiguredError(
                    f"{meta['label']} API key is not configured in Vault or .env ({meta['env_var']})"
                )

            if cfg.provider == "anthropic":
                async for ev in self._stream_anthropic(base_url, api_key, cfg, system_prompt, req.user_prompt):
                    if ev["type"] == "delta":
                        chunks.append(ev["text"])
                        yield ev
                    elif ev["type"] == "usage":
                        in_tok = ev.get("in_tok", in_tok)
                        out_tok = ev.get("out_tok", out_tok)
            elif cfg.provider == "gemini":
                async for ev in self._stream_gemini(base_url, api_key, cfg, system_prompt, req.user_prompt):
                    if ev["type"] == "delta":
                        chunks.append(ev["text"])
                        yield ev
                    elif ev["type"] == "usage":
                        in_tok = ev.get("in_tok", in_tok)
                        out_tok = ev.get("out_tok", out_tok)
            elif cfg.provider == "ollama":
                try:
                    async for ev in self._stream_ollama(base_url, cfg, system_prompt, req.user_prompt):
                        if ev["type"] == "delta":
                            chunks.append(ev["text"])
                            yield ev
                        elif ev["type"] == "usage":
                            in_tok = ev.get("in_tok", in_tok)
                            out_tok = ev.get("out_tok", out_tok)
                except Exception as exc:
                    raise ProviderNotConfiguredError(
                        f"Ollama endpoint '{base_url}' is unreachable or returned an error: {exc}"
                    ) from exc
            else:
                async for ev in self._stream_openai_compat(base_url, api_key, cfg, system_prompt, req.user_prompt):
                    if ev["type"] == "delta":
                        chunks.append(ev["text"])
                        yield ev
                    elif ev["type"] == "usage":
                        in_tok = ev.get("in_tok", in_tok)
                        out_tok = ev.get("out_tok", out_tok)

        full_text = "".join(chunks)
        if out_tok == 0 and full_text:
            out_tok = max(1, len(full_text) // 4)
        if in_tok == 0:
            in_tok = max(1, (len(system_prompt) + len(req.user_prompt)) // 4)
        latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
        cost = self.estimate_cost_usd(cfg.provider, in_tok, out_tok)
        yield {
            "type": "done",
            "response": LLMResponse(
                provider=cfg.provider,
                model_name=cfg.model_name,
                stage_role=cfg.stage_role,
                content=full_text,
                prompt_tokens=in_tok,
                completion_tokens=out_tok,
                total_tokens=in_tok + out_tok,
                cost_usd=cost,
                latency_ms=latency_ms,
                injected_objectives=injected,
                parsed_json=parse_structured_json(full_text),
            ),
        }

    async def _stream_anthropic(
        self,
        base_url: str,
        api_key: str,
        cfg: StageRoutingConfig,
        system_prompt: str,
        user_prompt: str,
    ) -> AsyncIterator[Dict[str, Any]]:
        headers = {
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }
        payload = {
            "model": cfg.model_name,
            "max_tokens": cfg.max_tokens,
            "temperature": cfg.temperature,
            "stream": True,
            "system": system_prompt,
            "messages": [{"role": "user", "content": user_prompt}],
        }
        timeout = aiohttp.ClientTimeout(total=max(self.timeout_seconds, 120.0))
        in_tok = 0
        out_tok = 0
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.post(base_url, headers=headers, json=payload) as resp:
                if resp.status >= 400:
                    err = await resp.text()
                    raise RuntimeError(f"Anthropic API error {resp.status}: {err[:400]}")
                async for raw_line in resp.content:
                    line = raw_line.decode("utf-8", errors="ignore").strip()
                    if not line.startswith("data:"):
                        continue
                    data_str = line[5:].strip()
                    if not data_str or data_str == "[DONE]":
                        continue
                    try:
                        obj = json.loads(data_str)
                    except Exception:
                        continue
                    ev_type = obj.get("type")
                    if ev_type == "message_start":
                        usage = (obj.get("message") or {}).get("usage") or {}
                        in_tok = int(usage.get("input_tokens") or in_tok)
                    elif ev_type == "content_block_delta":
                        delta = obj.get("delta") or {}
                        if delta.get("type") == "text_delta" and delta.get("text"):
                            yield {"type": "delta", "text": str(delta["text"])}
                    elif ev_type == "message_delta":
                        usage = obj.get("usage") or {}
                        out_tok = int(usage.get("output_tokens") or out_tok)
        yield {"type": "usage", "in_tok": in_tok, "out_tok": out_tok}

    async def _stream_gemini(
        self,
        base_url: str,
        api_key: str,
        cfg: StageRoutingConfig,
        system_prompt: str,
        user_prompt: str,
    ) -> AsyncIterator[Dict[str, Any]]:
        url = f"{base_url.rstrip('/')}/{cfg.model_name}:streamGenerateContent?alt=sse&key={api_key}"
        payload = {
            "system_instruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {
                "temperature": cfg.temperature,
                "maxOutputTokens": cfg.max_tokens,
            },
        }
        timeout = aiohttp.ClientTimeout(total=max(self.timeout_seconds, 120.0))
        in_tok = 0
        out_tok = 0
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.post(url, json=payload) as resp:
                if resp.status >= 400:
                    err = await resp.text()
                    raise RuntimeError(f"Gemini API error {resp.status}: {err[:400]}")
                async for raw_line in resp.content:
                    line = raw_line.decode("utf-8", errors="ignore").strip()
                    if not line.startswith("data:"):
                        continue
                    data_str = line[5:].strip()
                    if not data_str or data_str == "[DONE]":
                        continue
                    try:
                        obj = json.loads(data_str)
                    except Exception:
                        continue
                    candidates = obj.get("candidates") or []
                    if candidates:
                        parts = (candidates[0].get("content") or {}).get("parts") or []
                        for p in parts:
                            if p.get("text"):
                                yield {"type": "delta", "text": str(p["text"])}
                    usage = obj.get("usageMetadata") or {}
                    if usage:
                        in_tok = int(usage.get("promptTokenCount") or in_tok)
                        out_tok = int(usage.get("candidatesTokenCount") or out_tok)
        yield {"type": "usage", "in_tok": in_tok, "out_tok": out_tok}

    async def _stream_openai_compat(
        self,
        base_url: str,
        api_key: str,
        cfg: StageRoutingConfig,
        system_prompt: str,
        user_prompt: str,
    ) -> AsyncIterator[Dict[str, Any]]:
        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }
        if cfg.provider == "openrouter":
            headers["HTTP-Referer"] = "https://oxhunter.local"
            headers["X-Title"] = "OxHunter Control Plane"
        payload = {
            "model": cfg.model_name,
            "temperature": cfg.temperature,
            "max_tokens": cfg.max_tokens,
            "stream": True,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        timeout = aiohttp.ClientTimeout(total=max(self.timeout_seconds, 120.0))
        in_tok = 0
        out_tok = 0
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.post(base_url, headers=headers, json=payload) as resp:
                if resp.status >= 400:
                    err = await resp.text()
                    raise RuntimeError(f"{cfg.provider} API error {resp.status}: {err[:400]}")
                async for raw_line in resp.content:
                    line = raw_line.decode("utf-8", errors="ignore").strip()
                    if not line.startswith("data:"):
                        continue
                    data_str = line[5:].strip()
                    if not data_str or data_str == "[DONE]":
                        continue
                    try:
                        obj = json.loads(data_str)
                    except Exception:
                        continue
                    choices = obj.get("choices") or []
                    if choices:
                        delta = choices[0].get("delta") or {}
                        content = delta.get("content")
                        if content:
                            yield {"type": "delta", "text": str(content)}
                    usage = obj.get("usage") or {}
                    if usage:
                        in_tok = int(usage.get("prompt_tokens") or in_tok)
                        out_tok = int(usage.get("completion_tokens") or out_tok)
        yield {"type": "usage", "in_tok": in_tok, "out_tok": out_tok}

    async def _stream_ollama(
        self,
        base_url: str,
        cfg: StageRoutingConfig,
        system_prompt: str,
        user_prompt: str,
    ) -> AsyncIterator[Dict[str, Any]]:
        url = f"{base_url.rstrip('/')}/api/chat"
        payload = {
            "model": cfg.model_name,
            "stream": True,
            "options": {"temperature": cfg.temperature},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        timeout = aiohttp.ClientTimeout(total=max(self.timeout_seconds, 120.0))
        in_tok = 0
        out_tok = 0
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.post(url, json=payload) as resp:
                if resp.status >= 400:
                    err = await resp.text()
                    raise RuntimeError(f"Ollama API error {resp.status}: {err[:400]}")
                async for raw_line in resp.content:
                    line = raw_line.decode("utf-8", errors="ignore").strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                    except Exception:
                        continue
                    piece = (obj.get("message") or {}).get("content")
                    if piece:
                        yield {"type": "delta", "text": str(piece)}
                    if obj.get("done"):
                        in_tok = int(obj.get("prompt_eval_count") or in_tok)
                        out_tok = int(obj.get("eval_count") or out_tok)
        yield {"type": "usage", "in_tok": in_tok, "out_tok": out_tok}

    async def _call_anthropic(
        self,
        base_url: str,
        api_key: str,
        cfg: StageRoutingConfig,
        system_prompt: str,
        user_prompt: str,
    ) -> Tuple[str, int, int]:
        headers = {
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }
        payload = {
            "model": cfg.model_name,
            "max_tokens": cfg.max_tokens,
            "temperature": cfg.temperature,
            "system": system_prompt,
            "messages": [{"role": "user", "content": user_prompt}],
        }
        timeout = aiohttp.ClientTimeout(total=self.timeout_seconds)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.post(base_url, headers=headers, json=payload) as resp:
                data = await resp.json()
                if resp.status >= 400:
                    raise RuntimeError(f"Anthropic API error {resp.status}: {data}")
                blocks = data.get("content", [])
                text = "\n".join(b.get("text", "") for b in blocks if b.get("type") == "text")
                usage = data.get("usage", {})
                return text, int(usage.get("input_tokens", 0)), int(usage.get("output_tokens", 0))

    async def _call_gemini(
        self,
        base_url: str,
        api_key: str,
        cfg: StageRoutingConfig,
        system_prompt: str,
        user_prompt: str,
    ) -> Tuple[str, int, int]:
        url = f"{base_url.rstrip('/')}/{cfg.model_name}:generateContent?key={api_key}"
        payload = {
            "system_instruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {
                "temperature": cfg.temperature,
                "maxOutputTokens": cfg.max_tokens,
            },
        }
        timeout = aiohttp.ClientTimeout(total=self.timeout_seconds)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.post(url, json=payload) as resp:
                data = await resp.json()
                if resp.status >= 400:
                    raise RuntimeError(f"Gemini API error {resp.status}: {data}")
                candidates = data.get("candidates", [])
                parts = candidates[0].get("content", {}).get("parts", []) if candidates else []
                text = "\n".join(p.get("text", "") for p in parts)
                usage = data.get("usageMetadata", {})
                return (
                    text,
                    int(usage.get("promptTokenCount", 0)),
                    int(usage.get("candidatesTokenCount", 0)),
                )

    async def _call_openrouter_with_retry(
        self,
        base_url: str,
        api_key: str,
        cfg: StageRoutingConfig,
        system_prompt: str,
        user_prompt: str,
    ) -> Tuple[str, int, int]:
        """Execute OpenRouter request with automatic backoff + reduced max_tokens on 402/429."""
        active_cfg = cfg
        last_exc: Optional[Exception] = None
        for attempt in range(3):
            try:
                return await self._call_openai_compat(
                    base_url, api_key, active_cfg, system_prompt, user_prompt
                )
            except Exception as exc:
                last_exc = exc
                msg = str(exc).lower()
                is_retryable = (
                    "in_flight_budget_exhausted" in msg
                    or "429" in msg
                    or ("402" in msg and "in-flight" in msg)
                )
                if not is_retryable or attempt >= 2:
                    raise
                # Reduce max_tokens to shrink OpenRouter credit reservation and wait briefly
                shrunk_tokens = min(active_cfg.max_tokens, 1536 if attempt == 0 else 1024)
                active_cfg = StageRoutingConfig(
                    stage_role=active_cfg.stage_role,
                    provider=active_cfg.provider,
                    model_name=active_cfg.model_name,
                    temperature=active_cfg.temperature,
                    max_tokens=shrunk_tokens,
                    budget_cap_usd=active_cfg.budget_cap_usd,
                    custom_objective=active_cfg.custom_objective,
                    enabled=active_cfg.enabled,
                )
                await asyncio.sleep(5.0 * (attempt + 1))
        raise last_exc or RuntimeError("OpenRouter call failed")

    async def _call_openai_compat(
        self,
        base_url: str,
        api_key: str,
        cfg: StageRoutingConfig,
        system_prompt: str,
        user_prompt: str,
    ) -> Tuple[str, int, int]:
        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }
        if cfg.provider == "openrouter":
            headers["HTTP-Referer"] = "https://oxhunter.local"
            headers["X-Title"] = "OxHunter Control Plane"
        payload = {
            "model": cfg.model_name,
            "temperature": cfg.temperature,
            "max_tokens": cfg.max_tokens,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        timeout = aiohttp.ClientTimeout(total=self.timeout_seconds)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.post(base_url, headers=headers, json=payload) as resp:
                data = await resp.json()
                if resp.status >= 400:
                    raise RuntimeError(f"{cfg.provider} API error {resp.status}: {data}")
                choices = data.get("choices") or []
                first_choice = choices[0] if choices and isinstance(choices[0], dict) else {}
                msg_obj = first_choice.get("message") or {}
                raw_content = msg_obj.get("content")
                if raw_content is None:
                    raw_content = msg_obj.get("reasoning") or ""
                text = str(raw_content) if raw_content is not None else ""
                usage = data.get("usage") or {}
                return (
                    text,
                    int(usage.get("prompt_tokens") or 0),
                    int(usage.get("completion_tokens") or 0),
                )

    async def _call_ollama(
        self,
        base_url: str,
        cfg: StageRoutingConfig,
        system_prompt: str,
        user_prompt: str,
    ) -> Tuple[str, int, int]:
        url = f"{base_url.rstrip('/')}/api/chat"
        payload = {
            "model": cfg.model_name,
            "stream": False,
            "options": {"temperature": cfg.temperature},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        timeout = aiohttp.ClientTimeout(total=self.timeout_seconds)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.post(url, json=payload) as resp:
                data = await resp.json()
                if resp.status >= 400:
                    raise RuntimeError(f"Ollama API error {resp.status}: {data}")
                text = data.get("message", {}).get("content", "")
                return (
                    text,
                    int(data.get("prompt_eval_count", 0)),
                    int(data.get("eval_count", 0)),
                )


llm_router = HybridLLMRouter()
