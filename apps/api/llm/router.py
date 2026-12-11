from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

import aiohttp


class BudgetExceededError(Exception):
    """Raised when an engagement or stage exceeds its configured USD budget cap."""


SUPPORTED_PROVIDERS: Dict[str, Dict[str, Any]] = {
    "anthropic": {
        "label": "Anthropic Claude",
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
        "label": "Local Ollama",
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
    allow_offline_simulation: bool = True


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
    simulated: bool = False


class HybridLLMRouter:
    """Unified async LLM router across Anthropic, Gemini, OpenAI, DeepSeek, OpenRouter, and Ollama."""

    def __init__(self, timeout_seconds: float = 45.0) -> None:
        self.timeout_seconds = timeout_seconds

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
    ) -> tuple[str, List[str]]:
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

    def _resolve_credentials(self, provider: str, explicit_key: Optional[str], explicit_url: Optional[str]) -> tuple[str, str]:
        meta = SUPPORTED_PROVIDERS.get(provider, SUPPORTED_PROVIDERS["openai"])
        env_val = os.getenv(meta["env_var"], "")
        if provider == "ollama":
            url = explicit_url or explicit_key or env_val or meta["base_url"]
            return "", url.rstrip("/")
        api_key = explicit_key or env_val
        base_url = explicit_url or meta["base_url"]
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
        if cfg.provider != "ollama" and not api_key:
            if req.allow_offline_simulation:
                return self._simulate_response(cfg, system_prompt, req.user_prompt, injected, started)
            raise RuntimeError(f"Missing API key for LLM provider '{cfg.provider}'")

        try:
            if cfg.provider == "anthropic":
                content, in_tok, out_tok = await self._call_anthropic(
                    base_url, api_key, cfg, system_prompt, req.user_prompt
                )
            elif cfg.provider == "gemini":
                content, in_tok, out_tok = await self._call_gemini(
                    base_url, api_key, cfg, system_prompt, req.user_prompt
                )
            elif cfg.provider == "ollama":
                content, in_tok, out_tok = await self._call_ollama(
                    base_url, cfg, system_prompt, req.user_prompt
                )
            else:
                # OpenAI, DeepSeek, OpenRouter all follow OpenAI-compatible chat completions
                content, in_tok, out_tok = await self._call_openai_compat(
                    base_url, api_key, cfg, system_prompt, req.user_prompt
                )
        except Exception:
            if req.allow_offline_simulation and cfg.provider == "ollama":
                return self._simulate_response(cfg, system_prompt, req.user_prompt, injected, started)
            raise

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
            simulated=False,
        )

    def _simulate_response(
        self,
        cfg: StageRoutingConfig,
        system_prompt: str,
        user_prompt: str,
        injected: List[str],
        started: float,
    ) -> LLMResponse:
        prompt_tokens = max(64, (len(system_prompt) + len(user_prompt)) // 4)
        obj_note = f" | Active objective: {injected[0][:120]}" if injected else ""
        if cfg.stage_role == "critic":
            content = json.dumps(
                {
                    "verdict": "SURVIVES",
                    "confidence": "CONFIRMED",
                    "rationale": f"Distinct hunt and replay observations corroborate unauthorized cross-actor access.{obj_note}",
                }
            )
        elif cfg.stage_role == "replay_validator":
            content = json.dumps(
                {
                    "reproduced": True,
                    "status": "CONFIRMED",
                    "summary": f"Independent replay confirmed reproducible response delta across authorized test actors.{obj_note}",
                }
            )
        elif cfg.stage_role == "wave_hunter":
            content = json.dumps(
                {
                    "status": "HYPOTHESIS",
                    "attempts": 8,
                    "summary": f"Bounded wave analysis mapped target surface and flagged candidate authorization boundary.{obj_note}",
                }
            )
        else:
            content = (
                f"[{cfg.stage_role}:{cfg.provider}/{cfg.model_name}] "
                f"Processed stage analysis within guardrail boundaries.{obj_note}"
            )
        completion_tokens = max(32, len(content) // 4)
        total_tokens = prompt_tokens + completion_tokens
        cost = self.estimate_cost_usd(cfg.provider, prompt_tokens, completion_tokens)
        latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
        return LLMResponse(
            provider=cfg.provider,
            model_name=cfg.model_name,
            stage_role=cfg.stage_role,
            content=content,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            total_tokens=total_tokens,
            cost_usd=cost,
            latency_ms=latency_ms,
            injected_objectives=injected,
            simulated=True,
        )

    async def _call_anthropic(
        self,
        base_url: str,
        api_key: str,
        cfg: StageRoutingConfig,
        system_prompt: str,
        user_prompt: str,
    ) -> tuple[str, int, int]:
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
    ) -> tuple[str, int, int]:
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

    async def _call_openai_compat(
        self,
        base_url: str,
        api_key: str,
        cfg: StageRoutingConfig,
        system_prompt: str,
        user_prompt: str,
    ) -> tuple[str, int, int]:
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
                choices = data.get("choices", [])
                text = choices[0].get("message", {}).get("content", "") if choices else ""
                usage = data.get("usage", {})
                return (
                    text,
                    int(usage.get("prompt_tokens", 0)),
                    int(usage.get("completion_tokens", 0)),
                )

    async def _call_ollama(
        self,
        base_url: str,
        cfg: StageRoutingConfig,
        system_prompt: str,
        user_prompt: str,
    ) -> tuple[str, int, int]:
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
