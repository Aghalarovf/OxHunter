from __future__ import annotations

import asyncio
import json
import logging
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Coroutine, Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qs, urlparse

from sqlalchemy import select

from core.db import db_manager
from core.vault import get_vault
from integrations.live_state import sync_live_state_async
from integrations.safety_proxy import SafetyProxyClient, safety_proxy_client
from integrations.sandbox_client import SandboxClient, sandbox_client
from llm.router import (
    DEFAULT_STAGE_MATRIX,
    BudgetExceededError,
    HybridLLMRouter,
    LLMRequest,
    ProviderNotConfiguredError,
    StageRoutingConfig,
    llm_router,
)
from models.entities import (
    AuditLog,
    Engagement,
    Finding,
    Run,
    SessionState,
    StageConfig,
    TrafficEvent,
    VaultSecret,
    WaveJob,
)
from orchestrator.events import EventBus, event_bus
from orchestrator.surface_intelligence import (
    compare_actor_authorization,
    compute_differential_verdict,
    detect_vulnerable_js_libraries,
    extract_http_surface_profile,
    extract_js_client_intelligence,
    extract_smart_body_excerpt,
    load_compact_surface_memory,
    load_scan_depth_config,
    update_surface_memory,
)

URL_EXTRACT_RE = re.compile(r"https?://[^\s\"'<>`)\]]+")


def _normalize_target_url(target_url: str, in_scope: List[str]) -> str:
    """Ensure target_url has a valid scheme and hostname (never https://./ or double-scheme)."""
    candidates: List[str] = []
    if target_url and target_url.strip():
        candidates.append(target_url.strip())
    for item in in_scope or []:
        if item and item.strip():
            candidates.append(item.strip())

    for raw in candidates:
        val = raw
        # Fix accidental double scheme like https://http://... or https://https://...
        val = re.sub(r"^https?://(https?://)", r"\1", val, flags=re.IGNORECASE)
        if not re.match(r"^https?://", val, flags=re.IGNORECASE):
            val = val.lstrip("*.")
            if not val or val in {".", ".."} or not any(c.isalnum() for c in val):
                continue
            val = f"https://{val}"
        parsed = urlparse(val)
        host = (parsed.hostname or "").strip().lower()
        if not host or host in {".", ".."} or not any(c.isalnum() for c in host):
            continue
        return f"{parsed.scheme}://{parsed.netloc}{parsed.path}".rstrip("/")
    return ""


logger = logging.getLogger("oxhunter.orchestrator")

# Control-flow exceptions that must still pause/stop/abort the run intentionally.
# All other unexpected runtime/DB/tool/LLM exceptions are logged and recovered so the scan continues.
_FATAL_PIPELINE_EXCEPTIONS = (
    BudgetExceededError,
    ProviderNotConfiguredError,
    asyncio.CancelledError,
)


class OrchestratorState(str, Enum):
    SCOPE_COMPILE = "SCOPE_COMPILE"
    STEP1_RECON = "STEP1_RECON"
    STEP1_AUTH_MAP = "STEP1_AUTH_MAP"
    STEP1_WAVE_HUNT = "STEP1_WAVE_HUNT"
    STEP2_REPLAY_VERIFY = "STEP2_REPLAY_VERIFY"
    STEP2_CRITIC_GATE = "STEP2_CRITIC_GATE"
    REPORTING = "REPORTING"
    COMPLETED = "COMPLETED"
    PAUSED = "PAUSED"
    KILLED = "KILLED"
    FAILED = "FAILED"


ALLOWED_TRANSITIONS: Dict[OrchestratorState, Set[OrchestratorState]] = {
    OrchestratorState.SCOPE_COMPILE: {
        OrchestratorState.STEP1_RECON,
        OrchestratorState.PAUSED,
        OrchestratorState.KILLED,
        OrchestratorState.FAILED,
    },
    OrchestratorState.STEP1_RECON: {
        OrchestratorState.STEP1_AUTH_MAP,
        OrchestratorState.PAUSED,
        OrchestratorState.KILLED,
        OrchestratorState.FAILED,
    },
    OrchestratorState.STEP1_AUTH_MAP: {
        OrchestratorState.STEP1_WAVE_HUNT,
        OrchestratorState.STEP2_REPLAY_VERIFY,
        OrchestratorState.PAUSED,
        OrchestratorState.KILLED,
        OrchestratorState.FAILED,
    },
    OrchestratorState.STEP1_WAVE_HUNT: {
        OrchestratorState.STEP2_REPLAY_VERIFY,
        OrchestratorState.REPORTING,
        OrchestratorState.PAUSED,
        OrchestratorState.KILLED,
        OrchestratorState.FAILED,
    },
    OrchestratorState.STEP2_REPLAY_VERIFY: {
        OrchestratorState.STEP2_CRITIC_GATE,
        OrchestratorState.STEP1_WAVE_HUNT,
        OrchestratorState.REPORTING,
        OrchestratorState.PAUSED,
        OrchestratorState.KILLED,
        OrchestratorState.FAILED,
    },
    OrchestratorState.STEP2_CRITIC_GATE: {
        OrchestratorState.STEP1_WAVE_HUNT,
        OrchestratorState.REPORTING,
        OrchestratorState.PAUSED,
        OrchestratorState.KILLED,
        OrchestratorState.FAILED,
    },
    OrchestratorState.REPORTING: {
        OrchestratorState.COMPLETED,
        OrchestratorState.PAUSED,
        OrchestratorState.KILLED,
        OrchestratorState.FAILED,
    },
    OrchestratorState.PAUSED: {
        OrchestratorState.SCOPE_COMPILE,
        OrchestratorState.STEP1_RECON,
        OrchestratorState.STEP1_AUTH_MAP,
        OrchestratorState.STEP1_WAVE_HUNT,
        OrchestratorState.STEP2_REPLAY_VERIFY,
        OrchestratorState.STEP2_CRITIC_GATE,
        OrchestratorState.REPORTING,
        OrchestratorState.KILLED,
        OrchestratorState.FAILED,
    },
    OrchestratorState.COMPLETED: set(),
    OrchestratorState.KILLED: set(),
    OrchestratorState.FAILED: set(),
}


def promote_finding_gate(
    hunt_observation_id: str,
    replay_observation_id: str,
    critic_verdict: str,
) -> Tuple[bool, str]:
    """Enforce VerumX8 promotion gate: distinct hunt + replay OBS and Critic SURVIVES."""
    if not hunt_observation_id or not hunt_observation_id.strip():
        return False, "DENIED: missing hunt_observation_id"
    if not replay_observation_id or not replay_observation_id.strip():
        return False, "DENIED: missing replay_observation_id (independent Replay Validator required)"
    if hunt_observation_id.strip() == replay_observation_id.strip():
        return False, "DENIED: replay_observation_id must be distinct from hunt_observation_id"
    if (critic_verdict or "").strip().upper() != "SURVIVES":
        return False, f"DENIED: critic verdict is '{critic_verdict}', requires SURVIVES"
    return True, "SURVIVES"


@dataclass
class RunRuntime:
    engagement_id: str
    organization_id: str
    run_id: str
    state: OrchestratorState = OrchestratorState.SCOPE_COMPILE
    resume_state: OrchestratorState = OrchestratorState.STEP1_WAVE_HUNT
    resume_from: OrchestratorState = OrchestratorState.SCOPE_COMPILE
    step_mode: str = "STEP_1"
    max_parallel_hunters: int = 3
    active_objective: str = ""
    stage_objectives: Dict[str, str] = field(default_factory=dict)
    paused_event: asyncio.Event = field(default_factory=asyncio.Event)
    killed: bool = False
    task: Optional[asyncio.Task[Any]] = None
    worker_tasks: Set[asyncio.Task[Any]] = field(default_factory=set)
    stage_spend: Dict[str, float] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.paused_event.set()


class TwoStepOrchestrator:
    """Real VerumX8 Two-Step State Machine Orchestrator wired to verumx-runner sandbox, Safety Proxy, and fail-closed HybridLLMRouter."""

    def __init__(
        self,
        router: Optional[HybridLLMRouter] = None,
        bus: Optional[EventBus] = None,
        proxy_client: Optional[SafetyProxyClient] = None,
        sandbox: Optional[SandboxClient] = None,
        kill_proxy_callback: Optional[Callable[[str], Coroutine[Any, Any, Dict[str, Any]]]] = None,
        kill_sandbox_callback: Optional[Callable[[str], Coroutine[Any, Any, Dict[str, Any]]]] = None,
    ) -> None:
        self.router = router or llm_router
        self.bus = bus or event_bus
        self.proxy_client = proxy_client or safety_proxy_client
        self.sandbox = sandbox or sandbox_client
        self._kill_proxy_callback = kill_proxy_callback
        self._kill_sandbox_callback = kill_sandbox_callback
        self._runtimes: Dict[str, RunRuntime] = {}
        self._browser_sem = asyncio.Semaphore(1)

    def set_kill_proxy_callback(
        self, callback: Optional[Callable[[str], Coroutine[Any, Any, Dict[str, Any]]]]
    ) -> None:
        self._kill_proxy_callback = callback

    def set_kill_sandbox_callback(
        self, callback: Optional[Callable[[str], Coroutine[Any, Any, Dict[str, Any]]]]
    ) -> None:
        self._kill_sandbox_callback = callback

    def get_runtime(self, engagement_id: str) -> Optional[RunRuntime]:
        return self._runtimes.get(engagement_id)

    def validate_transition(
        self, current: OrchestratorState, target: OrchestratorState
    ) -> None:
        if current == target:
            return
        allowed = ALLOWED_TRANSITIONS.get(current, set())
        if target not in allowed:
            raise ValueError(f"Illegal state transition: {current.value} -> {target.value}")

    async def start_run(
        self,
        engagement_id: str,
        organization_id: str,
        auto_execute: bool = True,
        step_delay_seconds: float = 0.0,
        resume_from: Optional[OrchestratorState] = None,
    ) -> Run:
        existing = self._runtimes.get(engagement_id)
        if existing and existing.task and not existing.task.done() and not existing.killed:
            async with db_manager.session() as db:
                run = await db.get(Run, existing.run_id)
                if run:
                    return run

        initial_state = resume_from or OrchestratorState.SCOPE_COMPILE
        async with db_manager.session() as db:
            engagement = await db.get(Engagement, engagement_id)
            if not engagement or engagement.organization_id != organization_id:
                raise ValueError("Engagement not found")

            run = Run(
                organization_id=organization_id,
                engagement_id=engagement_id,
                state=initial_state.value,
                step_mode=engagement.current_step or "STEP_1",
                max_parallel_hunters=max(1, engagement.max_parallel_hunters),
                active_objective=engagement.custom_objective or "",
            )
            db.add(run)
            engagement.status = initial_state.value
            db.add(
                AuditLog(
                    organization_id=organization_id,
                    engagement_id=engagement_id,
                    action="orchestrator.rerun" if resume_from else "orchestrator.start",
                    severity="info",
                    message=(
                        f"Resumed Two-Step Orchestrator run {run.id} from checkpoint {initial_state.value}"
                        if resume_from
                        else f"Started Two-Step Orchestrator run {run.id}"
                    ),
                    details={
                        "run_id": run.id,
                        "max_parallel_hunters": run.max_parallel_hunters,
                        "resume_from": initial_state.value,
                    },
                )
            )
            await db.commit()
            await db.refresh(run)

        runtime = RunRuntime(
            engagement_id=engagement_id,
            organization_id=organization_id,
            run_id=run.id,
            state=initial_state,
            resume_from=initial_state,
            step_mode=run.step_mode,
            max_parallel_hunters=run.max_parallel_hunters,
            active_objective=run.active_objective,
        )
        self._runtimes[engagement_id] = runtime

        await self.bus.publish(
            engagement_id,
            "state_transition",
            {
                "from": None,
                "to": initial_state.value,
                "step_mode": runtime.step_mode,
                "reason": (
                    f"Re-running from checkpoint phase {initial_state.value}"
                    if resume_from
                    else "Engagement started"
                ),
            },
            run_id=run.id,
        )
        await sync_live_state_async(organization_id, engagement_id)

        if auto_execute:
            runtime.task = asyncio.create_task(
                self._execute_pipeline(runtime, step_delay_seconds=step_delay_seconds)
            )
        return run

    @staticmethod
    def _checkpoint_path(workspace_path: str) -> Optional[Path]:
        if not workspace_path:
            return None
        return Path(workspace_path) / "checkpoint.json"

    def _save_checkpoint(
        self,
        workspace_path: str,
        phase: OrchestratorState,
        discovered_endpoints: Optional[List[Dict[str, str]]] = None,
        candidates: Optional[List[Dict[str, Any]]] = None,
    ) -> None:
        cp_path = self._checkpoint_path(workspace_path)
        if cp_path is None:
            return
        try:
            existing: Dict[str, Any] = {}
            if cp_path.exists():
                existing = json.loads(cp_path.read_text(encoding="utf-8"))
            existing["phase"] = phase.value
            existing["updated_at"] = datetime.now(timezone.utc).isoformat()
            if discovered_endpoints is not None:
                existing["discovered_endpoints"] = discovered_endpoints
            if candidates is not None:
                existing["candidates"] = candidates
            cp_path.parent.mkdir(parents=True, exist_ok=True)
            cp_path.write_text(json.dumps(existing, indent=2, ensure_ascii=False), encoding="utf-8")
        except Exception:
            pass

    def _load_checkpoint(self, workspace_path: str) -> Dict[str, Any]:
        cp_path = self._checkpoint_path(workspace_path)
        if cp_path is None or not cp_path.exists():
            return {}
        try:
            data = json.loads(cp_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    async def rerun_from_checkpoint(
        self,
        engagement_id: str,
        organization_id: str,
        auto_execute: bool = True,
        step_delay_seconds: float = 0.0,
    ) -> Run:
        """Resume a FAILED/KILLED/COMPLETED engagement from its last saved phase checkpoint."""
        resume_phase = OrchestratorState.SCOPE_COMPILE
        async with db_manager.session() as db:
            eng = await db.get(Engagement, engagement_id)
            if not eng or eng.organization_id != organization_id:
                raise ValueError("Engagement not found")
            cp = self._load_checkpoint(eng.workspace_path)
            saved_phase = str(cp.get("phase") or "")
            valid_resume_phases = {
                OrchestratorState.SCOPE_COMPILE.value,
                OrchestratorState.STEP1_RECON.value,
                OrchestratorState.STEP1_AUTH_MAP.value,
                OrchestratorState.STEP1_WAVE_HUNT.value,
                OrchestratorState.STEP2_REPLAY_VERIFY.value,
                OrchestratorState.STEP2_CRITIC_GATE.value,
                OrchestratorState.REPORTING.value,
            }
            if saved_phase in valid_resume_phases:
                resume_phase = OrchestratorState(saved_phase)
        return await self.start_run(
            engagement_id=engagement_id,
            organization_id=organization_id,
            auto_execute=auto_execute,
            step_delay_seconds=step_delay_seconds,
            resume_from=resume_phase,
        )

    async def _transition(
        self, runtime: RunRuntime, target: OrchestratorState, reason: str = ""
    ) -> None:
        if runtime.killed and target != OrchestratorState.KILLED:
            raise asyncio.CancelledError("Engagement killed")
        prev = runtime.state
        self.validate_transition(prev, target)
        if target == OrchestratorState.PAUSED and prev not in {
            OrchestratorState.PAUSED,
            OrchestratorState.COMPLETED,
            OrchestratorState.KILLED,
            OrchestratorState.FAILED,
        }:
            runtime.resume_state = prev
        runtime.state = target
        if target in {OrchestratorState.STEP2_REPLAY_VERIFY, OrchestratorState.STEP2_CRITIC_GATE}:
            runtime.step_mode = "STEP_2"
        elif target in {
            OrchestratorState.STEP1_RECON,
            OrchestratorState.STEP1_AUTH_MAP,
            OrchestratorState.STEP1_WAVE_HUNT,
        }:
            runtime.step_mode = "STEP_1"

        async with db_manager.session() as db:
            run = await db.get(Run, runtime.run_id)
            eng = await db.get(Engagement, runtime.engagement_id)
            if run:
                run.state = target.value
                run.step_mode = runtime.step_mode
                if target in {
                    OrchestratorState.COMPLETED,
                    OrchestratorState.KILLED,
                    OrchestratorState.FAILED,
                }:
                    run.ended_at = datetime.now(timezone.utc)
            if eng:
                eng.status = target.value
                eng.current_step = runtime.step_mode
            await db.commit()

        await self.bus.publish(
            runtime.engagement_id,
            "state_transition",
            {
                "from": prev.value,
                "to": target.value,
                "step_mode": runtime.step_mode,
                "reason": reason,
            },
            run_id=runtime.run_id,
        )
        await sync_live_state_async(runtime.organization_id, runtime.engagement_id)

    async def _load_stage_configs(self, engagement_id: str) -> Dict[str, StageRoutingConfig]:
        configs: Dict[str, StageRoutingConfig] = {}
        vault_models: Dict[str, str] = {}
        async with db_manager.session() as db:
            eng = await db.get(Engagement, engagement_id)
            if eng is not None:
                pref_rows = (
                    await db.execute(
                        select(VaultSecret).where(
                            VaultSecret.organization_id == eng.organization_id,
                            VaultSecret.category.in_(["llm_api_key", "llm_provider_pref"]),
                        )
                    )
                ).scalars().all()
                for pr in pref_rows:
                    sm = (pr.metadata_json or {}).get("selected_model")
                    if isinstance(sm, str) and sm.strip():
                        vault_models[pr.provider] = sm.strip()
            res = await db.execute(
                select(StageConfig).where(StageConfig.engagement_id == engagement_id)
            )
            rows = res.scalars().all()
            for r in rows:
                configs[r.stage_role] = StageRoutingConfig(
                    stage_role=r.stage_role,
                    provider=r.provider,
                    model_name=r.model_name or vault_models.get(r.provider) or "",
                    temperature=r.temperature,
                    max_tokens=r.max_tokens,
                    budget_cap_usd=r.budget_cap_usd,
                    custom_objective=r.custom_objective,
                    enabled=r.enabled,
                )
        for role, defaults in DEFAULT_STAGE_MATRIX.items():
            if role not in configs:
                resolved_defaults = dict(defaults)
                if resolved_defaults["provider"] in vault_models:
                    resolved_defaults["model_name"] = vault_models[resolved_defaults["provider"]]
                configs[role] = StageRoutingConfig(stage_role=role, **resolved_defaults)
        return configs

    async def _resolve_org_provider_key(self, organization_id: str, provider: str) -> Optional[str]:
        vault = get_vault()
        async with db_manager.session() as db:
            res = await db.execute(
                select(VaultSecret).where(
                    VaultSecret.organization_id == organization_id,
                    VaultSecret.category == "llm_api_key",
                    VaultSecret.provider == provider,
                )
            )
            secret = res.scalars().first()
            if secret:
                try:
                    return vault.decrypt(secret.ciphertext, aad=organization_id)
                except Exception:
                    return None
        return None

    async def _load_dual_actor_env(self, engagement_id: str) -> Tuple[Dict[str, str], List[str]]:
        """Decrypt synced Dual-Actor sessions into ephemeral env vars for sandbox tool execution."""
        from integrations.session_bridge import session_bridge

        env_vars: Dict[str, str] = {}
        actors_present: List[str] = []
        async with db_manager.session() as db:
            rows = (
                await db.execute(
                    select(SessionState).where(SessionState.engagement_id == engagement_id)
                )
            ).scalars().all()
            for row in rows:
                try:
                    mat = session_bridge.decrypt_session_material(row)
                except Exception:
                    continue
                prefix = f"OXHUNTER_{row.actor.upper()}"
                actors_present.append(row.actor)
                if mat.get("cookies"):
                    env_vars[f"{prefix}_COOKIE"] = mat["cookies"]
                if mat.get("bearer"):
                    env_vars[f"{prefix}_BEARER"] = mat["bearer"]
                if mat.get("csrf"):
                    env_vars[f"{prefix}_CSRF"] = mat["csrf"]
        return env_vars, sorted(set(actors_present))

    async def _refresh_live_rps(self, runtime: RunRuntime) -> float:
        stats = await self.proxy_client.stats(runtime.engagement_id)
        rps = 0.0
        if stats.get("ok") and isinstance(stats.get("data"), dict):
            rps = float(stats["data"].get("current_rps") or 0.0)
        async with db_manager.session() as db:
            run = await db.get(Run, runtime.run_id)
            if run:
                run.current_rps = rps
                await db.commit()
        return rps

    async def _invoke_stage_llm(
        self,
        runtime: RunRuntime,
        stage_role: str,
        system_prompt: str,
        user_prompt: str,
        stage_configs: Dict[str, StageRoutingConfig],
    ) -> Dict[str, Any]:
        cfg = stage_configs.get(stage_role) or self.router.resolve_stage_config(stage_role)
        if stage_role in runtime.stage_objectives:
            cfg = StageRoutingConfig(
                stage_role=cfg.stage_role,
                provider=cfg.provider,
                model_name=cfg.model_name,
                temperature=cfg.temperature,
                max_tokens=cfg.max_tokens,
                budget_cap_usd=cfg.budget_cap_usd,
                custom_objective=runtime.stage_objectives[stage_role],
                enabled=cfg.enabled,
            )

        api_key = await self._resolve_org_provider_key(runtime.organization_id, cfg.provider)
        async with db_manager.session() as db:
            eng = await db.get(Engagement, runtime.engagement_id)
            spent_usd = eng.spent_usd if eng else 0.0
            budget_usd = eng.token_budget_usd if eng else 25.0

        parsed, resp = await self.router.complete_json(
            LLMRequest(
                stage_role=stage_role,
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                engagement_id=runtime.engagement_id,
                engagement_objective=runtime.active_objective,
                stage_config=cfg,
                api_key=api_key,
                spent_usd=spent_usd,
                engagement_budget_usd=budget_usd,
                stage_spent_usd=runtime.stage_spend.get(stage_role, 0.0),
            )
        )

        runtime.stage_spend[stage_role] = runtime.stage_spend.get(stage_role, 0.0) + resp.cost_usd
        live_rps = await self._refresh_live_rps(runtime)

        async with db_manager.session() as db:
            eng = await db.get(Engagement, runtime.engagement_id)
            run = await db.get(Run, runtime.run_id)
            if eng:
                eng.spent_usd = round(eng.spent_usd + resp.cost_usd, 6)
                eng.total_tokens += resp.total_tokens
            if run:
                run.cost_usd = round(run.cost_usd + resp.cost_usd, 6)
                run.total_tokens += resp.total_tokens
                run.current_rps = live_rps
            await db.commit()

        await self.bus.publish(
            runtime.engagement_id,
            "agent_thought",
            {
                "stage_role": stage_role,
                "provider": resp.provider,
                "model": resp.model_name,
                "tokens": resp.total_tokens,
                "cost_usd": resp.cost_usd,
                "injected_objectives": resp.injected_objectives,
                "thought": str(resp.content or "")[:800],
            },
            run_id=runtime.run_id,
        )
        await sync_live_state_async(runtime.organization_id, runtime.engagement_id)
        return {
            "content": resp.content,
            "parsed": parsed,
            "provider": resp.provider,
            "model_name": resp.model_name,
            "tokens": resp.total_tokens,
            "cost_usd": resp.cost_usd,
            "injected_objectives": resp.injected_objectives,
        }

    async def _run_sandbox_tool(
        self,
        runtime: RunRuntime,
        engagement_slug: str,
        stage_role: str,
        argv: List[str],
        timeout_seconds: int = 120,
        env_overrides: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        await self._check_control(runtime, 0.0)
        res = await self.sandbox.exec(
            engagement_id=runtime.engagement_id,
            engagement_slug=engagement_slug,
            argv=argv,
            timeout_seconds=timeout_seconds,
            env_overrides=env_overrides,
        )
        await self.bus.publish(
            runtime.engagement_id,
            "telemetry",
            {
                "kind": "tool_exec",
                "stage_role": stage_role,
                "command": argv,
                "exit_code": res.get("exit_code"),
                "blocked": res.get("blocked", False),
                "duration_ms": res.get("duration_ms", 0.0),
                "stdout_preview": str(res.get("stdout", ""))[:500],
                "stderr_preview": str(res.get("stderr", ""))[:300],
            },
            run_id=runtime.run_id,
        )
        return res

    async def _check_control(self, runtime: RunRuntime, delay: float) -> None:
        if runtime.killed:
            raise asyncio.CancelledError("Kill-switch triggered")
        await runtime.paused_event.wait()
        if runtime.killed:
            raise asyncio.CancelledError("Kill-switch triggered")
        if delay > 0:
            await asyncio.sleep(delay)

    @staticmethod
    def _extract_endpoints_from_output(
        stdout: str, source: str, allowed_hosts: Set[str]
    ) -> List[Dict[str, str]]:
        discovered: List[Dict[str, str]] = []
        seen: Set[Tuple[str, str]] = set()
        for url in URL_EXTRACT_RE.findall(stdout or ""):
            parsed = urlparse(url)
            host = parsed.netloc.lower()
            if not host:
                continue
            if allowed_hosts and not any(
                host == h or host.endswith("." + h) for h in allowed_hosts
            ):
                continue
            path = parsed.path or "/"
            key = ("GET", path)
            if key not in seen:
                seen.add(key)
                discovered.append({"method": "GET", "path": path, "url": url, "source": source})
        return discovered

    async def _record_observation(
        self,
        runtime: RunRuntime,
        engagement_slug: str,
        workspace_path: str,
        role: str,
        obs_id: str,
        payload: Dict[str, Any],
        has_verumx8: bool,
    ) -> None:
        record = {
            "observation_id": obs_id,
            "role": role,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            **payload,
        }
        if has_verumx8:
            await self._run_sandbox_tool(
                runtime,
                engagement_slug,
                "observe",
                [
                    "python3",
                    "/opt/verumx8/scripts/observe.py",
                    "--role",
                    role,
                    "--id",
                    obs_id,
                    "--json",
                    json.dumps(record)[:3000],
                ],
                timeout_seconds=30,
            )
        if workspace_path:
            obs_file = Path(workspace_path) / "evidence" / "observations.jsonl"
            obs_file.parent.mkdir(parents=True, exist_ok=True)
            with obs_file.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record) + "\n")

    async def _log_recovered_error(
        self,
        runtime: RunRuntime,
        stage_role: str,
        context: str,
        exc: Exception,
    ) -> None:
        """Record a non-fatal runtime/tool/LLM/DB error without aborting the scan."""
        err_text = f"{type(exc).__name__}: {exc}"
        logger.warning("Recovered non-fatal error in %s (%s): %s", context, runtime.engagement_id, err_text)
        try:
            await self.bus.publish(
                runtime.engagement_id,
                "agent_thought",
                {
                    "stage_role": stage_role,
                    "recovered_error": True,
                    "context": context,
                    "error": err_text[:800],
                    "thought": f"[{context}] Non-fatal error recovered ({err_text[:400]}) — continuing scan.",
                },
                run_id=runtime.run_id,
            )
        except Exception:
            pass
        try:
            async with db_manager.session() as db:
                db.add(
                    AuditLog(
                        organization_id=runtime.organization_id,
                        engagement_id=runtime.engagement_id,
                        action="orchestrator.error_recovered",
                        severity="warning",
                        message=f"[{context}] {err_text[:500]}",
                        details={"run_id": runtime.run_id, "stage_role": stage_role, "context": context},
                    )
                )
                await db.commit()
        except Exception:
            pass

    @staticmethod
    def list_live_browser_frames(workspace_path: str) -> List[Dict[str, Any]]:
        """Read persisted Live Browser frame metadata (newest first, up to 30 frames)."""
        if not workspace_path:
            return []
        meta_path = Path(workspace_path) / "live_browser" / "frames.json"
        if not meta_path.exists():
            return []
        try:
            raw = json.loads(meta_path.read_text(encoding="utf-8"))
            if isinstance(raw, list):
                return raw[:30]
        except Exception:
            pass
        return []

    async def capture_live_browser_frame(
        self,
        engagement_id: str,
        engagement_slug: str,
        workspace_path: str,
        url: str,
        worker_name: str = "live-browser",
        action: str = "navigate",
        run_id: Optional[str] = None,
        timeout_seconds: int = 35,
    ) -> Dict[str, Any]:
        """Run Playwright Chromium in verumx-runner, save JPEG frame into workspace, and broadcast via WebSocket."""
        clean_url = (url or "").strip()
        if not clean_url.startswith(("http://", "https://")):
            return {"ok": False, "error": "URL must start with http:// or https://"}

        frame_id = f"frame_{int(datetime.now(timezone.utc).timestamp() * 1000)}_{uuid.uuid4().hex[:6]}"
        sandbox_shot = f"/workspace/engagements/{engagement_slug}/live_browser/{frame_id}.jpg"
        ws_dir = Path(workspace_path) / "live_browser" if workspace_path else None
        if ws_dir is not None:
            ws_dir.mkdir(parents=True, exist_ok=True)

        async with self._browser_sem:
            exec_res = await self.sandbox.exec(
                engagement_id=engagement_slug,
                argv=[
                    "python3",
                    "/opt/sandbox/dom_inspector.py",
                    "--url",
                    clean_url,
                    "--screenshot",
                    sandbox_shot,
                ],
                timeout_seconds=timeout_seconds,
            )

        dom_json: Dict[str, Any] = {}
        stdout_text = str(exec_res.get("stdout", "")).strip()
        if stdout_text:
            for line in reversed(stdout_text.splitlines()):
                line = line.strip()
                if line.startswith("{") and line.endswith("}"):
                    try:
                        parsed = json.loads(line)
                        if isinstance(parsed, dict):
                            dom_json = parsed
                            break
                    except Exception:
                        pass

        host_shot = ws_dir / f"{frame_id}.jpg" if ws_dir is not None else None
        has_image = bool(host_shot and host_shot.exists() and host_shot.stat().st_size > 0)
        if not has_image:
            return {
                "ok": False,
                "dom": dom_json,
                "error": dom_json.get("error") or str(exec_res.get("stderr", ""))[:300] or "No screenshot captured",
            }

        frame_meta: Dict[str, Any] = {
            "frame_id": frame_id,
            "engagement_id": engagement_id,
            "url": str(dom_json.get("final_url") or clean_url),
            "requested_url": clean_url,
            "title": str(dom_json.get("title") or "")[:200],
            "status_code": int(dom_json.get("status_code") or 0),
            "worker_name": worker_name,
            "action": action[:160],
            "forms_count": len(dom_json.get("forms") or []),
            "xhr_count": len(dom_json.get("xhr_and_fetch") or []),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "image_url": f"/engagements/{engagement_id}/browser/frames/{frame_id}",
        }

        if ws_dir is not None:
            meta_path = ws_dir / "frames.json"
            frames = self.list_live_browser_frames(workspace_path)
            frames.insert(0, frame_meta)
            kept = frames[:30]
            dropped = frames[30:]
            for old in dropped:
                old_id = str(old.get("frame_id") or "")
                if old_id:
                    try:
                        (ws_dir / f"{old_id}.jpg").unlink(missing_ok=True)
                    except OSError:
                        pass
            try:
                tmp_meta = ws_dir / ".frames.json.tmp"
                tmp_meta.write_text(json.dumps(kept, indent=2, ensure_ascii=False), encoding="utf-8")
                tmp_meta.replace(meta_path)
            except Exception:
                pass

        try:
            await self.bus.publish(
                engagement_id,
                "browser_frame",
                frame_meta,
                run_id=run_id,
            )
        except Exception:
            pass

        return {"ok": True, "frame": frame_meta, "dom": dom_json}

    async def _execute_pipeline(
        self, runtime: RunRuntime, step_delay_seconds: float = 0.0
    ) -> None:
        try:
            stage_configs = await self._load_stage_configs(runtime.engagement_id)
            # In Single-Model mode or OpenRouter runs, cap parallel hunters to <= 2 so stages execute step-by-step
            unique_models = {(c.provider, c.model_name) for c in stage_configs.values()}
            uses_openrouter = any(c.provider == "openrouter" for c in stage_configs.values())
            if len(unique_models) <= 1 or uses_openrouter:
                runtime.max_parallel_hunters = min(runtime.max_parallel_hunters, 2)

            async with db_manager.session() as db:
                eng = await db.get(Engagement, runtime.engagement_id)
                if not eng:
                    raise RuntimeError("Engagement not found")
                eng_slug = eng.slug
                eng_in_scope = list(eng.in_scope or [])
                eng_target_url = _normalize_target_url(eng.target_url, eng_in_scope)
                eng_accounts = list(eng.authorized_test_accounts or [])
                eng_workspace = eng.workspace_path
                depth_cfg = load_scan_depth_config(eng_workspace)

            phase_order = [
                OrchestratorState.SCOPE_COMPILE,
                OrchestratorState.STEP1_RECON,
                OrchestratorState.STEP1_AUTH_MAP,
                OrchestratorState.STEP1_WAVE_HUNT,
                OrchestratorState.STEP2_REPLAY_VERIFY,
                OrchestratorState.STEP2_CRITIC_GATE,
                OrchestratorState.REPORTING,
            ]
            start_idx = phase_order.index(runtime.resume_from) if runtime.resume_from in phase_order else 0
            cp_data = self._load_checkpoint(eng_workspace) if start_idx > 0 else {}
            discovered_endpoints: List[Dict[str, str]] = list(cp_data.get("discovered_endpoints") or [])
            candidates: List[Dict[str, Any]] = list(cp_data.get("candidates") or [])

            # Always push policy & verify sandbox health before resuming any phase
            await self._check_control(runtime, step_delay_seconds)
            try:
                async with db_manager.session() as db:
                    eng_live = await db.get(Engagement, runtime.engagement_id)
                    if eng_live:
                        await self.proxy_client.push_policy(eng_live)
            except _FATAL_PIPELINE_EXCEPTIONS:
                raise
            except Exception as exc:
                await self._log_recovered_error(runtime, "coordinator", "proxy.push_policy", exc)

            available_tools: Dict[str, Any] = {}
            try:
                sb_health = await self.sandbox.health()
                if sb_health.get("reachable"):
                    available_tools = sb_health.get("tools") or {}
                else:
                    await self._log_recovered_error(
                        runtime,
                        "coordinator",
                        "sandbox.health",
                        RuntimeError(
                            f"Sandbox executor ({sb_health.get('url', self.sandbox.base_url)}) unreachable: "
                            f"{sb_health.get('error', sb_health.get('status', 'offline'))}"
                        ),
                    )
            except _FATAL_PIPELINE_EXCEPTIONS:
                raise
            except Exception as exc:
                await self._log_recovered_error(runtime, "coordinator", "sandbox.health", exc)

            # 1. SCOPE_COMPILE
            if start_idx <= 0:
                self._save_checkpoint(eng_workspace, OrchestratorState.SCOPE_COMPILE)
                try:
                    await self._invoke_stage_llm(
                        runtime,
                        "coordinator",
                        "Compile engagement scope, safety guardrails, and Step 1 reconnaissance plan. Respond in concise JSON.",
                        json.dumps(
                            {
                                "engagement_id": runtime.engagement_id,
                                "target_url": eng_target_url,
                                "in_scope": eng_in_scope,
                                "authorized_test_accounts": eng_accounts,
                                "available_sandbox_tools": available_tools,
                            }
                        ),
                        stage_configs,
                    )
                except _FATAL_PIPELINE_EXCEPTIONS:
                    raise
                except Exception as exc:
                    await self._log_recovered_error(runtime, "coordinator", "SCOPE_COMPILE", exc)

            # 2. STEP1_RECON: execute real recon tools in verumx-runner
            if start_idx <= 1:
                await self._check_control(runtime, step_delay_seconds)
                if runtime.state != OrchestratorState.STEP1_RECON:
                    await self._transition(runtime, OrchestratorState.STEP1_RECON, "Scope compiled & sandbox healthy")
                self._save_checkpoint(eng_workspace, OrchestratorState.STEP1_RECON)
                try:
                    discovered_endpoints = await self._run_real_recon(
                        runtime=runtime,
                        engagement_slug=eng_slug,
                        target_url=eng_target_url,
                        in_scope=eng_in_scope,
                        workspace_path=eng_workspace,
                        tools=available_tools,
                        stage_configs=stage_configs,
                        dom_inspect=bool(depth_cfg.get("dom_inspect", True)),
                    )
                except _FATAL_PIPELINE_EXCEPTIONS:
                    raise
                except Exception as exc:
                    await self._log_recovered_error(runtime, "recon", "STEP1_RECON", exc)
                self._save_checkpoint(
                    eng_workspace,
                    OrchestratorState.STEP1_AUTH_MAP,
                    discovered_endpoints=discovered_endpoints,
                )

            # 3. STEP1_AUTH_MAP: use real Dual-Actor sessions if synced
            actor_env: Dict[str, str] = {}
            actors_present: List[str] = []
            try:
                actor_env, actors_present = await self._load_dual_actor_env(runtime.engagement_id)
            except _FATAL_PIPELINE_EXCEPTIONS:
                raise
            except Exception as exc:
                await self._log_recovered_error(runtime, "auth_mapper", "load_dual_actor_env", exc)

            if start_idx <= 2:
                await self._check_control(runtime, step_delay_seconds)
                if runtime.state != OrchestratorState.STEP1_AUTH_MAP:
                    await self._transition(runtime, OrchestratorState.STEP1_AUTH_MAP, "Recon surface synced")
                self._save_checkpoint(
                    eng_workspace,
                    OrchestratorState.STEP1_AUTH_MAP,
                    discovered_endpoints=discovered_endpoints,
                )
                if actors_present and discovered_endpoints and available_tools.get("verumx8"):
                    try:
                        await self._run_sandbox_tool(
                            runtime,
                            eng_slug,
                            "auth_mapper",
                            [
                                "python3",
                                "/opt/verumx8/scripts/auth-matrix.py",
                                "--engagement",
                                eng_slug,
                            ],
                            timeout_seconds=90,
                            env_overrides=actor_env,
                        )
                    except _FATAL_PIPELINE_EXCEPTIONS:
                        raise
                    except Exception as exc:
                        await self._log_recovered_error(runtime, "auth_mapper", "auth-matrix.py", exc)
                try:
                    await self._invoke_stage_llm(
                        runtime,
                        "auth_mapper",
                        "Analyze authorized test accounts and synced Dual-Actor sessions against discovered endpoints. Return JSON.",
                        json.dumps(
                            {
                                "authorized_test_accounts": eng_accounts,
                                "synced_actors": actors_present,
                                "discovered_endpoint_count": len(discovered_endpoints),
                                "sample_endpoints": discovered_endpoints[:20],
                            }
                        ),
                        stage_configs,
                    )
                except _FATAL_PIPELINE_EXCEPTIONS:
                    raise
                except Exception as exc:
                    await self._log_recovered_error(runtime, "auth_mapper", "STEP1_AUTH_MAP", exc)
                self._save_checkpoint(
                    eng_workspace,
                    OrchestratorState.STEP1_WAVE_HUNT,
                    discovered_endpoints=discovered_endpoints,
                )

            # 4. STEP1_WAVE_HUNT: parallel wave hunters strictly over REAL discovered routes
            if start_idx <= 3:
                await self._check_control(runtime, step_delay_seconds)
                if runtime.state != OrchestratorState.STEP1_WAVE_HUNT:
                    await self._transition(runtime, OrchestratorState.STEP1_WAVE_HUNT, "Auth map ready")
                self._save_checkpoint(
                    eng_workspace,
                    OrchestratorState.STEP1_WAVE_HUNT,
                    discovered_endpoints=discovered_endpoints,
                )
                try:
                    candidates = await self._run_parallel_wave(
                        runtime=runtime,
                        engagement_slug=eng_slug,
                        target_url=eng_target_url,
                        workspace_path=eng_workspace,
                        stage_configs=stage_configs,
                        tools=available_tools,
                        actor_env=actor_env,
                        step_delay=step_delay_seconds,
                        max_slices=int(depth_cfg.get("wave_slices", 10)),
                        max_turns=int(depth_cfg.get("wave_turns", 4)),
                    )
                except _FATAL_PIPELINE_EXCEPTIONS:
                    raise
                except Exception as exc:
                    await self._log_recovered_error(runtime, "wave_hunter", "STEP1_WAVE_HUNT.wave1", exc)

                # 4B. Autonomous Free-Form Deep Audit (after VerumX8 skill waves complete)
                try:
                    freeform_candidates = await self._run_autonomous_deep_audit(
                        runtime=runtime,
                        engagement_slug=eng_slug,
                        target_url=eng_target_url,
                        in_scope=eng_in_scope,
                        discovered_endpoints=discovered_endpoints,
                        prior_candidates=candidates,
                        workspace_path=eng_workspace,
                        stage_configs=stage_configs,
                        tools=available_tools,
                        actor_env=actor_env,
                        step_delay=step_delay_seconds,
                        max_turns=int(depth_cfg.get("autonomous_turns", 6)),
                    )
                    candidates.extend(freeform_candidates)
                except _FATAL_PIPELINE_EXCEPTIONS:
                    raise
                except Exception as exc:
                    await self._log_recovered_error(runtime, "wave_hunter", "STEP1_WAVE_HUNT.autonomous", exc)

                self._save_checkpoint(
                    eng_workspace,
                    OrchestratorState.STEP2_REPLAY_VERIFY if candidates else OrchestratorState.REPORTING,
                    discovered_endpoints=discovered_endpoints,
                    candidates=candidates,
                )

            # 5. STEP2_REPLAY_VERIFY & 6. STEP2_CRITIC_GATE: strictly on real Step 1 candidates
            verified_count = 0
            if candidates and start_idx <= 5:
                await self._check_control(runtime, step_delay_seconds)
                if runtime.state != OrchestratorState.STEP2_REPLAY_VERIFY:
                    await self._transition(
                        runtime,
                        OrchestratorState.STEP2_REPLAY_VERIFY,
                        f"{len(candidates)} grounded hypothesis candidate(s) queued for independent replay",
                    )
                self._save_checkpoint(
                    eng_workspace,
                    OrchestratorState.STEP2_REPLAY_VERIFY,
                    discovered_endpoints=discovered_endpoints,
                    candidates=candidates,
                )
                replayed: List[Dict[str, Any]] = []
                try:
                    replayed = await self._run_replay_validation(
                        runtime=runtime,
                        engagement_slug=eng_slug,
                        workspace_path=eng_workspace,
                        candidates=candidates,
                        stage_configs=stage_configs,
                        tools=available_tools,
                        actor_env=actor_env,
                    )
                except _FATAL_PIPELINE_EXCEPTIONS:
                    raise
                except Exception as exc:
                    await self._log_recovered_error(runtime, "replay_validator", "STEP2_REPLAY_VERIFY", exc)

                await self._check_control(runtime, step_delay_seconds)
                if runtime.state != OrchestratorState.STEP2_CRITIC_GATE:
                    await self._transition(
                        runtime,
                        OrchestratorState.STEP2_CRITIC_GATE,
                        f"{len(replayed)} replayed observation(s) ready for Critic gate",
                    )
                self._save_checkpoint(
                    eng_workspace,
                    OrchestratorState.STEP2_CRITIC_GATE,
                    discovered_endpoints=discovered_endpoints,
                    candidates=candidates,
                )
                try:
                    verified_count = await self._run_critic_gate(
                        runtime=runtime,
                        replayed=replayed,
                        stage_configs=stage_configs,
                    )
                except _FATAL_PIPELINE_EXCEPTIONS:
                    raise
                except Exception as exc:
                    await self._log_recovered_error(runtime, "critic", "STEP2_CRITIC_GATE", exc)

            # 7. REPORTING
            await self._check_control(runtime, step_delay_seconds)
            if runtime.state != OrchestratorState.REPORTING:
                await self._transition(
                    runtime,
                    OrchestratorState.REPORTING,
                    f"{verified_count} verified finding(s) passed Replay + Critic",
                )
            self._save_checkpoint(
                eng_workspace,
                OrchestratorState.REPORTING,
                discovered_endpoints=discovered_endpoints,
                candidates=candidates,
            )
            if verified_count > 0:
                try:
                    await self._invoke_stage_llm(
                        runtime,
                        "reporter",
                        "Summarize verified findings concisely for security triage.",
                        json.dumps({"engagement_id": runtime.engagement_id, "verified_findings": verified_count}),
                        stage_configs,
                    )
                except _FATAL_PIPELINE_EXCEPTIONS:
                    raise
                except Exception as exc:
                    await self._log_recovered_error(runtime, "reporter", "REPORTING", exc)

            # 8. COMPLETED
            await self._check_control(runtime, step_delay_seconds)
            await self._transition(runtime, OrchestratorState.COMPLETED, "Two-Step workflow completed")
            await self.bus.publish(
                runtime.engagement_id,
                "telemetry",
                {
                    "status": "completed",
                    "verified_findings": verified_count,
                    "discovered_endpoints": len(discovered_endpoints),
                },
                run_id=runtime.run_id,
            )

        except BudgetExceededError as exc:
            await self.pause_run(runtime.engagement_id, reason=str(exc))
            await self.bus.publish(
                runtime.engagement_id,
                "budget_exceeded",
                {"message": str(exc)},
                run_id=runtime.run_id,
            )
        except ProviderNotConfiguredError as exc:
            await self._mark_failed(runtime, str(exc))
        except asyncio.CancelledError:
            if not runtime.killed:
                await self._mark_failed(runtime, "Run cancelled")
        except Exception as exc:
            await self._mark_failed(runtime, str(exc))

    async def _run_real_recon(
        self,
        runtime: RunRuntime,
        engagement_slug: str,
        target_url: str,
        in_scope: List[str],
        workspace_path: str,
        tools: Dict[str, Any],
        stage_configs: Dict[str, StageRoutingConfig],
        dom_inspect: bool = True,
    ) -> List[Dict[str, str]]:
        allowed_hosts: Set[str] = set()
        for entry in in_scope:
            cleaned = entry.strip().lower().lstrip("*.")
            if "://" in cleaned:
                cleaned = urlparse(cleaned).netloc.lower()
            if cleaned:
                allowed_hosts.add(cleaned)
        if target_url:
            t_host = urlparse(target_url).netloc.lower()
            if t_host:
                allowed_hosts.add(t_host)

        discovered: List[Dict[str, str]] = []
        primary_url = _normalize_target_url(target_url, in_scope) or (
            f"https://{next(iter(allowed_hosts))}" if allowed_hosts else ""
        )

        if primary_url:
            # 1. httpx probe
            if tools.get("httpx"):
                try:
                    res = await self._run_sandbox_tool(
                        runtime,
                        engagement_slug,
                        "recon",
                        ["httpx", "-silent", "-u", primary_url],
                        timeout_seconds=60,
                    )
                    discovered.extend(
                        self._extract_endpoints_from_output(res.get("stdout", ""), "httpx", allowed_hosts)
                    )
                except _FATAL_PIPELINE_EXCEPTIONS:
                    raise
                except Exception as exc:
                    await self._log_recovered_error(runtime, "recon", "recon.httpx", exc)

            # 2. subfinder for root domain (skip localhost/IP)
            root_host = urlparse(primary_url).hostname or ""
            if tools.get("subfinder") and root_host and not root_host.replace(".", "").isdigit() and root_host != "localhost":
                try:
                    await self._run_sandbox_tool(
                        runtime,
                        engagement_slug,
                        "recon",
                        ["subfinder", "-silent", "-d", root_host],
                        timeout_seconds=60,
                    )
                except _FATAL_PIPELINE_EXCEPTIONS:
                    raise
                except Exception as exc:
                    await self._log_recovered_error(runtime, "recon", "recon.subfinder", exc)

            # 3. katana crawl (extract dynamic routes, forms, query params, and JS endpoints; skip static media/css)
            if tools.get("katana"):
                try:
                    res = await self._run_sandbox_tool(
                        runtime,
                        engagement_slug,
                        "recon",
                        [
                            "katana",
                            "-silent",
                            "-d",
                            "3",
                            "-jc",
                            "-ef",
                            "css,png,jpg,jpeg,gif,svg,ico,woff,woff2,ttf,eot,map,mp4,webp",
                            "-u",
                            primary_url,
                        ],
                        timeout_seconds=90,
                    )
                    discovered.extend(
                        self._extract_endpoints_from_output(res.get("stdout", ""), "katana", allowed_hosts)
                    )
                except _FATAL_PIPELINE_EXCEPTIONS:
                    raise
                except Exception as exc:
                    await self._log_recovered_error(runtime, "recon", "recon.katana", exc)

            # 4. VerumX8 surface discovery
            if tools.get("verumx8"):
                try:
                    res = await self._run_sandbox_tool(
                        runtime,
                        engagement_slug,
                        "recon",
                        ["python3", "/opt/verumx8/scripts/discover_surface.py", "--target", primary_url],
                        timeout_seconds=90,
                    )
                    discovered.extend(
                        self._extract_endpoints_from_output(res.get("stdout", ""), "verumx8-discover", allowed_hosts)
                    )
                except _FATAL_PIPELINE_EXCEPTIONS:
                    raise
                except Exception as exc:
                    await self._log_recovered_error(runtime, "recon", "recon.verumx8", exc)

            # 5. OxSpaSidecar SPA route extraction
            if tools.get("oxspa_sidecar"):
                try:
                    res = await self._run_sandbox_tool(
                        runtime,
                        engagement_slug,
                        "recon",
                        ["python3", "/opt/oxburp/OxSpaSidecar.py", "--url", primary_url],
                        timeout_seconds=90,
                    )
                    discovered.extend(
                        self._extract_endpoints_from_output(res.get("stdout", ""), "oxspa", allowed_hosts)
                    )
                except _FATAL_PIPELINE_EXCEPTIONS:
                    raise
                except Exception as exc:
                    await self._log_recovered_error(runtime, "recon", "recon.oxspa", exc)

            # 6. Playwright Headless DOM & XHR Surface Inspector + Live Browser Frame #1
            if dom_inspect and (tools.get("dom_inspector") or tools.get("playwright")):
                try:
                    cap = await self.capture_live_browser_frame(
                        engagement_id=runtime.engagement_id,
                        engagement_slug=engagement_slug,
                        workspace_path=workspace_path,
                        url=primary_url,
                        worker_name="recon",
                        action="Step 1 Recon — Initial DOM & Surface Capture",
                        run_id=runtime.run_id,
                        timeout_seconds=60,
                    )
                    dom_json = cap.get("dom") if isinstance(cap.get("dom"), dict) else {}
                    if isinstance(dom_json, dict) and dom_json.get("ok"):
                        update_surface_memory(workspace_path, primary_url, dom_snapshot=dom_json)
                        for rt in dom_json.get("same_origin_routes") or []:
                            discovered.append({"method": "GET", "path": str(rt), "source": "playwright-dom"})
                        for xhr in dom_json.get("xhr_and_fetch") or []:
                            if isinstance(xhr, dict) and xhr.get("url"):
                                xp = urlparse(str(xhr["url"]))
                                if not xp.netloc or xp.netloc.lower() in allowed_hosts:
                                    xroute = f"{xp.path or '/'}{('?' + xp.query) if xp.query else ''}"
                                    discovered.append(
                                        {
                                            "method": str(xhr.get("method") or "GET").upper(),
                                            "path": xroute,
                                            "source": "playwright-xhr",
                                        }
                                    )
                except _FATAL_PIPELINE_EXCEPTIONS:
                    raise
                except Exception as exc:
                    await self._log_recovered_error(runtime, "recon", "recon.dom_inspector", exc)

            # 7. Passive Well-Known & Metadata Discovery (/robots.txt, /.well-known/jwks.json, /.well-known/openid-configuration)
            try:
                base_origin = f"{urlparse(primary_url).scheme}://{urlparse(primary_url).netloc}"
                well_known_found: Dict[str, Any] = {}
                for meta_path in ("/robots.txt", "/.well-known/jwks.json", "/.well-known/openid-configuration"):
                    meta_url = f"{base_origin}{meta_path}"
                    m_res = await self._run_sandbox_tool(
                        runtime,
                        engagement_slug,
                        "recon",
                        ["curl", "-i", "-sS", "-m", "10", meta_url],
                        timeout_seconds=20,
                    )
                    m_raw = str(m_res.get("stdout", ""))
                    m_prof = extract_http_surface_profile(m_raw, meta_url)
                    if m_prof.get("status_code") == 200 and not m_prof.get("soft_404_detected"):
                        discovered.append({"method": "GET", "path": meta_path, "source": "well-known-recon"})
                        body_part = m_raw.replace("\r\n", "\n").split("\n\n", 1)[-1]
                        if meta_path == "/robots.txt":
                            rob_routes: List[str] = []
                            for line in body_part.splitlines():
                                m_rob = re.match(r"^\s*(?:Disallow|Allow)\s*:\s*(/\S*)", line, re.IGNORECASE)
                                if m_rob:
                                    rpath = m_rob.group(1).strip()
                                    if rpath and rpath != "/":
                                        rob_routes.append(rpath)
                                        discovered.append({"method": "GET", "path": rpath, "source": "robots.txt"})
                            well_known_found[meta_path] = {"status": 200, "routes": rob_routes[:30]}
                        else:
                            well_known_found[meta_path] = {
                                "status": 200,
                                "content_type": m_prof.get("content_type", ""),
                                "json_keys": m_prof.get("json_keys", [])[:20],
                                "body_preview": body_part[:600],
                            }
                if well_known_found:
                    update_surface_memory(workspace_path, primary_url, well_known=well_known_found)
            except _FATAL_PIPELINE_EXCEPTIONS:
                raise
            except Exception as exc:
                await self._log_recovered_error(runtime, "recon", "recon.well_known", exc)

            # 8. Passive Client-Side JS Dependency & Request-Schema Inspector
            try:
                base_origin = f"{urlparse(primary_url).scheme}://{urlparse(primary_url).netloc}"
                js_candidates: List[str] = []
                seen_js: Set[str] = set()
                mem_now = load_compact_surface_memory(workspace_path)
                for p_item in [ep.get("path", "") for ep in discovered] + list(mem_now.get("all_js_and_spa_routes") or []):
                    ps = str(p_item or "").strip()
                    p_low = urlparse(ps).path.lower()
                    if p_low.endswith(".js") and ps not in seen_js:
                        seen_js.add(ps)
                        js_candidates.append(ps)

                # Flag any vulnerable/EOL client-side JS library names immediately
                all_js_libs = detect_vulnerable_js_libraries(js_candidates)
                if all_js_libs:
                    update_surface_memory(workspace_path, primary_url, vulnerable_libs=all_js_libs)

                # Prioritize app-specific scripts (stock, xml, search, subscribe, oauth, deparam, logger, auth)
                priority_kws = ("xml", "stock", "subscribe", "search", "deparam", "oauth", "auth", "logger", "cart", "api", "admin")
                js_candidates.sort(
                    key=lambda u: (0 if any(k in u.lower() for k in priority_kws) else 1, len(u))
                )
                for js_path in js_candidates[:8]:
                    js_url = js_path if js_path.startswith(("http://", "https://")) else f"{base_origin}/{js_path.lstrip('/')}"
                    j_res = await self._run_sandbox_tool(
                        runtime,
                        engagement_slug,
                        "recon",
                        ["curl", "-sS", "-m", "10", js_url],
                        timeout_seconds=20,
                    )
                    j_body = str(j_res.get("stdout", ""))
                    if j_body.strip():
                        intel = extract_js_client_intelligence(j_body, js_path)
                        update_surface_memory(workspace_path, primary_url, js_intel=intel)
                        for api_rt in intel.get("api_routes") or []:
                            discovered.append({"method": "GET", "path": str(api_rt), "source": f"js:{Path(urlparse(js_path).path).name}"})
            except _FATAL_PIPELINE_EXCEPTIONS:
                raise
            except Exception as exc:
                await self._log_recovered_error(runtime, "recon", "recon.js_intelligence", exc)

        # Sync real discovered surface into workspace & DB
        from integrations.verumx_sync import verumx_syncer

        mapped, deep, unknown = 0, 0, 0
        try:
            if workspace_path:
                ws_path = Path(workspace_path)
                if ws_path.exists():
                    if discovered:
                        verumx_syncer.append_surface_endpoints(ws_path, discovered)
                    snap = verumx_syncer.sync_workspace_snapshot(ws_path)
                    cov = snap["coverage"]
                    mapped = int(cov["mapped"])
                    deep = int(cov["deep"])
                    unknown = int(cov["unknown"])
                    # Combine workspace endpoints with newly parsed endpoints
                    for row in cov.get("rows", []):
                        parts = row.get("node", "").split(" ", 1)
                        if len(parts) == 2:
                            discovered.append({"method": parts[0], "path": parts[1], "source": row.get("feeds", "coverage")})

            async with db_manager.session() as db:
                eng = await db.get(Engagement, runtime.engagement_id)
                if eng:
                    eng.coverage_mapped = mapped
                    eng.coverage_deep = deep
                    eng.coverage_unknown = unknown
                    await db.commit()

            await self.bus.publish(
                runtime.engagement_id,
                "coverage_update",
                {"mapped": mapped, "deep": deep, "unknown": unknown},
                run_id=runtime.run_id,
            )
        except _FATAL_PIPELINE_EXCEPTIONS:
            raise
        except Exception as exc:
            await self._log_recovered_error(runtime, "recon", "recon.sync_surface", exc)

        try:
            await self._invoke_stage_llm(
                runtime,
                "recon",
                "Summarize real reconnaissance findings from sandbox tool output. Never invent endpoints.",
                json.dumps(
                    {
                        "primary_url": primary_url,
                        "mapped": mapped,
                        "unknown": unknown,
                        "endpoints": discovered[:30],
                    }
                ),
                stage_configs,
            )
        except _FATAL_PIPELINE_EXCEPTIONS:
            raise
        except Exception as exc:
            await self._log_recovered_error(runtime, "recon", "recon.summary_llm", exc)
        return discovered

    @staticmethod
    def _score_and_classify_path(path: str) -> Optional[Tuple[int, str]]:
        """Score a discovered path by security relevance and assign an audit category; return None for static noise."""
        clean = (path or "").strip()
        if not clean:
            return None
        parsed = urlparse(clean)
        path_only = (parsed.path or clean).lower()
        query = (parsed.query or "").lower()
        full_low = f"{path_only}?{query}" if query else path_only

        static_exts = (
            ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
            ".woff", ".woff2", ".ttf", ".eot", ".map", ".webp", ".mp4", ".pdf",
        )
        if any(path_only.endswith(ext) for ext in static_exts):
            return None

        # Ignore static asset subdirectories (/resources/, /static/, /assets/) unless it is a security-relevant .js file
        if path_only.startswith(("/resources/", "/static/", "/assets/")) and not path_only.endswith(".js"):
            return None

        # Client-side JS: keep security-relevant app & legacy library JS files
        if path_only.endswith(".js"):
            js_interesting = any(
                kw in path_only
                for kw in (
                    "search", "param", "deparam", "auth", "login", "oauth", "jwt", "admin",
                    "api", "token", "cart", "checkout", "user", "config", "logger",
                    "stock", "xml", "subscribe", "angular", "redirect", "order", "refund", "session",
                )
            )
            if not js_interesting:
                return None
            return (45, "client-js-audit")

        score = 40
        if query:
            score += 80
        if any(kw in full_low for kw in ("search", "query", "q=", "product", "item", "id=", "category", "comment", "post", "blog", "subscribe")):
            return (score + 55, "input-validation")
        if any(kw in full_low for kw in ("login", "signin", "signup", "register", "auth", "oauth", "jwks", ".well-known", "account", "password", "reset", "session")):
            return (score + 65, "auth-session")
        if "graphql" in full_low:
            return (score + 65, "gql-field")
        if any(kw in full_low for kw in ("redirect", "next=", "url=", "return", "callback", "stock", "fetch", "proxy", "webhook")):
            return (score + 60, "ssrf-redirect")
        if any(kw in full_low for kw in ("admin", "api", "rest", "cart", "order", "checkout", "profile", "user", "export", "report", "download", "tenant", "role")):
            return (score + 55, "access-control")
        if path_only in {"/", ""}:
            return (30, "config-headers")
        return (score + 20, "input-validation")

    @staticmethod
    def _canonical_route_signature(path: str) -> Tuple[str, Tuple[str, ...]]:
        """Collapse parameterized duplicates like /catalog/product?productId=14,15,16 or /users/1,/users/2 into one template."""
        parsed = urlparse((path or "").strip())
        raw_path = (parsed.path or "/").rstrip("/") or "/"
        norm_segs: List[str] = []
        for seg in raw_path.split("/"):
            if not seg:
                continue
            if seg.isdigit():
                norm_segs.append("{id}")
            elif re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", seg):
                norm_segs.append("{uuid}")
            elif len(seg) >= 16 and re.fullmatch(r"[0-9a-fA-F]+", seg):
                norm_segs.append("{hex}")
            else:
                norm_segs.append(seg.lower())
        norm_path = "/" + "/".join(norm_segs) if norm_segs else "/"
        param_names = tuple(sorted(k.lower() for k in parse_qs(parsed.query, keep_blank_values=True).keys()))
        return (norm_path, param_names)

    async def _collect_real_surface_slices(
        self, engagement_id: str, workspace_path: str, max_slices: int = 10
    ) -> List[Tuple[str, str]]:
        """Gather prioritized, deduplicated (path, audit_kind) slices from real coverage, hunt-state, surface_memory, and TrafficEvents."""
        from integrations.verumx_sync import verumx_syncer

        paths: List[str] = []
        seen_paths: Set[str] = set()

        def _add_path(p: str) -> None:
            clean = (p or "").strip()
            if clean and clean not in seen_paths:
                seen_paths.add(clean)
                paths.append(clean)

        if workspace_path and Path(workspace_path).exists():
            snap = verumx_syncer.sync_workspace_snapshot(Path(workspace_path))
            for row in snap["coverage"].get("rows", []):
                node = row.get("node", "")
                _add_path(node.split(" ", 1)[1] if " " in node else node)
            for ep in snap["hunt_state"].get("endpoints", []):
                _add_path(ep.get("path", ""))
            mem = load_compact_surface_memory(workspace_path)
            for rt in mem.get("all_js_and_spa_routes") or []:
                _add_path(str(rt))
            for ds in mem.get("dom_snapshots") or []:
                for fm in ds.get("forms") or []:
                    act = str(fm.get("action") or "").strip()
                    if act.startswith("/"):
                        _add_path(act)

        async with db_manager.session() as db:
            events = (
                await db.execute(
                    select(TrafficEvent)
                    .where(
                        TrafficEvent.engagement_id == engagement_id,
                        TrafficEvent.blocked.is_(False),
                    )
                    .order_by(TrafficEvent.created_at.desc())
                    .limit(150)
                )
            ).scalars().all()
            for ev in events:
                if ev.path:
                    _add_path(ev.path)

        ranked: List[Tuple[int, str, str]] = []
        seen_signatures: Set[Tuple[str, Tuple[str, ...]]] = set()
        js_kept = 0
        for path in paths:
            scored = self._score_and_classify_path(path)
            if scored is None:
                continue
            sig = self._canonical_route_signature(path)
            if sig in seen_signatures:
                continue
            seen_signatures.add(sig)
            score, kind = scored
            if kind == "client-js-audit":
                if js_kept >= 4:
                    continue
                js_kept += 1
            ranked.append((score, path, kind))

        ranked.sort(key=lambda item: item[0], reverse=True)
        return [(path, kind) for _, path, kind in ranked[: max(1, max_slices)]]

    async def _run_parallel_wave(
        self,
        runtime: RunRuntime,
        engagement_slug: str,
        target_url: str,
        workspace_path: str,
        stage_configs: Dict[str, StageRoutingConfig],
        tools: Dict[str, Any],
        actor_env: Dict[str, str],
        step_delay: float,
        max_slices: int = 10,
        max_turns: int = 4,
    ) -> List[Dict[str, Any]]:
        slices = await self._collect_real_surface_slices(
            runtime.engagement_id, workspace_path, max_slices=max_slices
        )
        if not slices:
            await self.bus.publish(
                runtime.engagement_id,
                "agent_thought",
                {
                    "stage_role": "wave_hunter",
                    "thought": "No discovered endpoints in workspace or traffic history; 0 wave jobs queued.",
                },
                run_id=runtime.run_id,
            )
            return []

        sem = asyncio.Semaphore(max(1, runtime.max_parallel_hunters))
        candidates: List[Dict[str, Any]] = []

        async def _worker(idx: int, target_path: str, kind: str) -> Optional[Dict[str, Any]]:
            async with sem:
                await self._check_control(runtime, step_delay)
                worker_name = f"wave-hunter-{idx + 1}"
                async with db_manager.session() as db:
                    job = WaveJob(
                        organization_id=runtime.organization_id,
                        engagement_id=runtime.engagement_id,
                        run_id=runtime.run_id,
                        wave_number=1,
                        worker_name=worker_name,
                        stage_role="wave_hunter",
                        target_path=target_path,
                        hunt_kind=kind,
                        status="RUNNING",
                    )
                    db.add(job)
                    await db.commit()
                    await db.refresh(job)
                    job_id = job.id

                await self.bus.publish(
                    runtime.engagement_id,
                    "wave_update",
                    {
                        "job_id": job_id,
                        "worker_name": worker_name,
                        "target_path": target_path,
                        "hunt_kind": kind,
                        "status": "RUNNING",
                    },
                    run_id=runtime.run_id,
                )

                safe_base = _normalize_target_url(target_url, [])
                full_endpoint = (
                    target_path
                    if target_path.startswith(("http://", "https://"))
                    else f"{safe_base.rstrip('/')}/{target_path.lstrip('/')}"
                    if safe_base
                    else target_path
                )

                # Multi-turn iterative security assessment loop (bounded turns per slice with Baseline Diff & Surface Memory)
                turn_history: List[Dict[str, Any]] = []
                baseline_profile: Optional[Dict[str, Any]] = None
                dual_actor_diff: Optional[Dict[str, Any]] = None
                total_tokens = 0
                total_cost = 0.0
                last_provider = ""
                last_model = ""
                last_tool_argv: List[str] = ["curl", "-i", "-sS", "-m", "15", full_endpoint]
                last_tool_out: Dict[str, Any] = {}
                has_candidate = False
                cand_obj: Optional[Dict[str, Any]] = None
                summary = ""

                # Optional deterministic 3-way Dual-Actor authorization diff when Actor A & Actor B sessions are synced
                has_dual_actors = any(k.startswith("OXHUNTER_A_") for k in actor_env) and any(
                    k.startswith("OXHUNTER_B_") for k in actor_env
                )
                if has_dual_actors and kind in ("access-control", "auth-session"):
                    try:
                        unauth_r = await self._run_sandbox_tool(
                            runtime, engagement_slug, "wave_hunter", ["curl", "-i", "-sS", "-m", "12", full_endpoint], timeout_seconds=30
                        )
                        a_hdr = actor_env.get("OXHUNTER_A_BEARER")
                        b_hdr = actor_env.get("OXHUNTER_B_BEARER")
                        a_cmd = ["curl", "-i", "-sS", "-m", "12"]
                        if a_hdr:
                            a_cmd.extend(["-H", f"Authorization: Bearer {a_hdr}"])
                        elif actor_env.get("OXHUNTER_A_COOKIE"):
                            a_cmd.extend(["-H", f"Cookie: {actor_env['OXHUNTER_A_COOKIE']}"])
                        a_cmd.append(full_endpoint)

                        b_cmd = ["curl", "-i", "-sS", "-m", "12"]
                        if b_hdr:
                            b_cmd.extend(["-H", f"Authorization: Bearer {b_hdr}"])
                        elif actor_env.get("OXHUNTER_B_COOKIE"):
                            b_cmd.extend(["-H", f"Cookie: {actor_env['OXHUNTER_B_COOKIE']}"])
                        b_cmd.append(full_endpoint)

                        a_r = await self._run_sandbox_tool(
                            runtime, engagement_slug, "wave_hunter", a_cmd, timeout_seconds=30, env_overrides=actor_env
                        )
                        b_r = await self._run_sandbox_tool(
                            runtime, engagement_slug, "wave_hunter", b_cmd, timeout_seconds=30, env_overrides=actor_env
                        )
                        dual_actor_diff = compare_actor_authorization(
                            str(unauth_r.get("stdout", "")),
                            str(a_r.get("stdout", "")),
                            str(b_r.get("stdout", "")),
                            endpoint=full_endpoint,
                        )
                    except _FATAL_PIPELINE_EXCEPTIONS:
                        raise
                    except Exception as exc:
                        await self._log_recovered_error(runtime, "wave_hunter", f"{worker_name}.dual_actor_diff", exc)

                # Capture Live Browser frame when worker begins inspecting a web route
                if (
                    (tools.get("dom_inspector") or tools.get("playwright"))
                    and full_endpoint.startswith(("http://", "https://"))
                    and kind != "client-js-audit"
                ):
                    try:
                        await self.capture_live_browser_frame(
                            engagement_id=runtime.engagement_id,
                            engagement_slug=engagement_slug,
                            workspace_path=workspace_path,
                            url=full_endpoint,
                            worker_name=worker_name,
                            action=f"Wave 1 ({kind}) — {target_path}",
                            run_id=runtime.run_id,
                            timeout_seconds=25,
                        )
                    except Exception:
                        pass

                for turn in range(1, max_turns + 1):
                    await self._check_control(runtime, step_delay)
                    is_final_turn = turn == max_turns
                    try:
                        compact_mem = load_compact_surface_memory(workspace_path)
                        step_res = await self._invoke_stage_llm(
                            runtime,
                            "wave_hunter",
                            (
                                "You are a senior autonomous security assessor (VerumX8 Step 1 Wave Hunter) running inside "
                                "an isolated Docker container (verumx-runner) with bash, curl, python3, Playwright dom_inspector.py, and recon tools.\n"
                                "Work methodically like an experienced pentester on an authorized target:\n"
                                "- Turn 1: Inspect the endpoint baseline (HTTP status, security headers, cookies, HTML forms, "
                                "query/body parameters, linked API endpoints, or JS sink patterns). Check js_intelligence and "
                                "vulnerable_libraries in context — if a JS script shows an endpoint expects XML/JSON or loads a legacy library, test accordingly.\n"
                                "- Subsequent turns: Based ONLY on what you observed in prior turns, run targeted, bounded "
                                "verification checks for the assigned audit category (input reflection/validation, parameter "
                                "handling, XML/JSON parsing, auth/session controls, access control, CORS/header misconfigurations, or DOM sinks via /opt/sandbox/dom_inspector.py).\n"
                                "- PIVOT RULE: If a parameter is strictly type-validated (e.g. rejects non-integers with 400 Invalid), "
                                "do NOT waste remaining turns retrying the same parameter — immediately pivot to secondary forms/POST actions "
                                "(e.g. XML/JSON endpoints discovered on the page), headers/cookies, or conclude early.\n"
                                "- NEVER fabricate findings. Only report a vulnerability when real stdout/stderr proves it.\n"
                                "Respond ONLY in strict compact JSON (keep tool_argv short, under 250 chars):\n"
                                'If running a check (not final turn): {"action": "run_tool", "tool_argv": ["..."], "rationale": "..."}\n'
                                'If concluding: {"action": "conclude", "has_candidate": true|false, "summary": "...", '
                                '"candidate": {"title": "...", "vulnerability_class": "...", "cwe_id": "CWE-...", '
                                '"severity": "critical|high|medium|low", "cvss_score": 7.5, "endpoint": "...", '
                                '"http_method": "GET|POST", "evidence": "...", "impact": "...", "remediation": "..."} | null}'
                            ),
                            json.dumps(
                                {
                                    "worker": worker_name,
                                    "turn": turn,
                                    "max_turns": max_turns,
                                    "must_conclude_after_this": is_final_turn,
                                    "endpoint": full_endpoint,
                                    "target_path": target_path,
                                    "audit_category": kind,
                                    "available_tools": tools,
                                    "oob_interactsh_available": bool(tools.get("interactsh_client")),
                                    "dom_inspector_script": "/opt/sandbox/dom_inspector.py",
                                    "js_intelligence": compact_mem.get("js_intelligence") or {},
                                    "vulnerable_libraries": compact_mem.get("vulnerable_libraries") or [],
                                    "well_known_metadata": compact_mem.get("well_known_metadata") or {},
                                    "dual_actor_diff": dual_actor_diff,
                                    "active_objective": runtime.active_objective,
                                    "prior_turns": turn_history[-3:],
                                }
                            ),
                            stage_configs,
                        )

                        total_tokens += int(step_res["tokens"])
                        total_cost = round(total_cost + float(step_res["cost_usd"]), 6)
                        last_provider = step_res["provider"]
                        last_model = step_res["model_name"]
                        step_json = step_res.get("parsed") or {}
                        raw_action = str(step_json.get("action") or "").lower()
                        # Only conclude early if the model explicitly returned a valid parsed conclude JSON
                        if raw_action == "conclude" and turn > 1:
                            has_candidate = bool(step_json.get("has_candidate")) and not bool(last_tool_out.get("blocked"))
                            cand_obj = step_json.get("candidate") if isinstance(step_json.get("candidate"), dict) else None
                            summary = str(step_json.get("summary") or "")[:500]
                            break

                        tool_argv = step_json.get("tool_argv")
                        if isinstance(tool_argv, str) and tool_argv.strip():
                            tool_argv = ["bash", "-lc", tool_argv.strip()]
                        elif isinstance(step_json.get("command"), str) and step_json["command"].strip():
                            tool_argv = ["bash", "-lc", step_json["command"].strip()]
                        if not isinstance(tool_argv, list) or not all(isinstance(a, str) and a for a in tool_argv):
                            if is_final_turn and turn_history:
                                # Skip redundant fallback curl on final turn if we already have turn_history to evaluate
                                tool_argv = []
                            else:
                                tool_argv = ["curl", "-i", "-sS", "-m", "15", full_endpoint]

                        if tool_argv:
                            last_tool_argv = tool_argv
                            tool_out = await self._run_sandbox_tool(
                                runtime,
                                engagement_slug,
                                "wave_hunter",
                                tool_argv,
                                timeout_seconds=60,
                                env_overrides=actor_env,
                            )
                            last_tool_out = tool_out
                            raw_stdout = str(tool_out.get("stdout", ""))
                            cur_profile = extract_http_surface_profile(raw_stdout, full_endpoint)
                            html_libs = detect_vulnerable_js_libraries([], raw_stdout)
                            update_surface_memory(
                                workspace_path,
                                full_endpoint,
                                profile=cur_profile,
                                vulnerable_libs=html_libs or None,
                            )
                            diff_verdict: Optional[Dict[str, Any]] = None
                            if baseline_profile is None and cur_profile.get("status_code"):
                                baseline_profile = cur_profile
                            elif baseline_profile is not None and cur_profile.get("status_code"):
                                diff_verdict = compute_differential_verdict(baseline_profile, cur_profile)

                            public_prof = {k: v for k, v in cur_profile.items() if not k.startswith("_")}
                            turn_history.append(
                                {
                                    "turn": turn,
                                    "rationale": str(step_json.get("rationale") or "")[:300],
                                    "command": tool_argv,
                                    "exit_code": tool_out.get("exit_code"),
                                    "blocked": tool_out.get("blocked", False),
                                    "surface_profile": public_prof,
                                    "baseline_diff": diff_verdict,
                                    "stdout": extract_smart_body_excerpt(raw_stdout, max_chars=4500),
                                    "stderr": str(tool_out.get("stderr", ""))[:800],
                                }
                            )

                        if is_final_turn:
                            eval_res = await self._invoke_stage_llm(
                                runtime,
                                "wave_hunter",
                                (
                                    "Final evaluation of all observed sandbox turns below. Do NOT fabricate findings. "
                                    'Respond ONLY in JSON: {"has_candidate": true|false, "summary": "...", "candidate": {...}|null}. '
                                    "Set has_candidate=true ONLY if concrete vulnerability evidence appears in stdout/stderr."
                                ),
                                json.dumps(
                                    {
                                        "endpoint": full_endpoint,
                                        "audit_category": kind,
                                        "turns": turn_history,
                                    }
                                ),
                                stage_configs,
                            )
                            total_tokens += int(eval_res["tokens"])
                            total_cost = round(total_cost + float(eval_res["cost_usd"]), 6)
                            last_provider = eval_res["provider"]
                            last_model = eval_res["model_name"]
                            eval_json = eval_res.get("parsed") or {}
                            has_candidate = bool(eval_json.get("has_candidate")) and not bool(last_tool_out.get("blocked"))
                            cand_obj = eval_json.get("candidate") if isinstance(eval_json.get("candidate"), dict) else None
                            summary = str(eval_json.get("summary") or eval_res.get("content", ""))[:500]
                    except _FATAL_PIPELINE_EXCEPTIONS:
                        raise
                    except Exception as exc:
                        await self._log_recovered_error(runtime, "wave_hunter", f"{worker_name}.turn_{turn}", exc)
                        turn_history.append({"turn": turn, "error": f"{type(exc).__name__}: {exc}"[:300]})
                        continue

                candidate_result: Optional[Dict[str, Any]] = None
                hunt_obs_id = ""
                if has_candidate and cand_obj:
                    hunt_obs_id = f"OBS-HUNT-{uuid.uuid4().hex[:8].upper()}"
                    await self._record_observation(
                        runtime=runtime,
                        engagement_slug=engagement_slug,
                        workspace_path=workspace_path,
                        role="hunt",
                        obs_id=hunt_obs_id,
                        payload={
                            "endpoint": full_endpoint,
                            "hunt_kind": kind,
                            "turns": len(turn_history),
                            "command": last_tool_argv,
                            "exit_code": last_tool_out.get("exit_code"),
                            "stdout_excerpt": str(last_tool_out.get("stdout", ""))[:1500],
                        },
                        has_verumx8=bool(tools.get("verumx8")),
                    )
                    candidate_result = {
                        "target_path": target_path,
                        "endpoint": cand_obj.get("endpoint") or full_endpoint,
                        "http_method": str(cand_obj.get("http_method") or "GET").upper(),
                        "hunt_kind": kind,
                        "hunt_observation_id": hunt_obs_id,
                        "hunt_stdout": str(last_tool_out.get("stdout", ""))[:2000],
                        "reproduction_argv": last_tool_argv,
                        "candidate": cand_obj,
                    }
                    if tools.get("dom_inspector") or tools.get("playwright"):
                        try:
                            await self.capture_live_browser_frame(
                                engagement_id=runtime.engagement_id,
                                engagement_slug=engagement_slug,
                                workspace_path=workspace_path,
                                url=str(candidate_result["endpoint"]),
                                worker_name=worker_name,
                                action=f"Candidate Found: {str(cand_obj.get('title') or kind)[:80]}",
                                run_id=runtime.run_id,
                                timeout_seconds=25,
                            )
                        except Exception:
                            pass

                async with db_manager.session() as db:
                    job = await db.get(WaveJob, job_id)
                    if job:
                        job.status = "COMPLETED"
                        job.attempts = len(turn_history) or 1
                        job.provider = last_provider
                        job.model_name = last_model
                        job.tokens_used = total_tokens
                        job.cost_usd = total_cost
                        job.summary = summary
                        job.result_payload = {
                            "turns": len(turn_history),
                            "command": last_tool_argv,
                            "exit_code": last_tool_out.get("exit_code"),
                            "blocked": last_tool_out.get("blocked", False),
                            "hunt_observation_id": hunt_obs_id,
                            "has_candidate": bool(candidate_result),
                        }
                        job.completed_at = datetime.now(timezone.utc)
                    eng = await db.get(Engagement, runtime.engagement_id)
                    if eng:
                        eng.coverage_deep += 1
                    await db.commit()

                await self.bus.publish(
                    runtime.engagement_id,
                    "wave_update",
                    {
                        "job_id": job_id,
                        "worker_name": worker_name,
                        "target_path": target_path,
                        "hunt_kind": kind,
                        "status": "COMPLETED",
                        "hunt_observation_id": hunt_obs_id or None,
                    },
                    run_id=runtime.run_id,
                )
                return candidate_result

        tasks = [asyncio.create_task(_worker(i, p, k)) for i, (p, k) in enumerate(slices)]
        runtime.worker_tasks.update(tasks)
        try:
            gathered = await asyncio.gather(*tasks, return_exceptions=True)
            fatal_exc: Optional[BaseException] = None
            for item in gathered:
                if isinstance(item, _FATAL_PIPELINE_EXCEPTIONS):
                    fatal_exc = item
                    continue
                if isinstance(item, Exception):
                    await self._log_recovered_error(runtime, "wave_hunter", "wave_worker", item)
                    continue
                if item is not None:
                    candidates.append(item)
            if fatal_exc is not None:
                raise fatal_exc
        finally:
            for t in tasks:
                runtime.worker_tasks.discard(t)
        return candidates

    async def _run_autonomous_deep_audit(
        self,
        runtime: RunRuntime,
        engagement_slug: str,
        target_url: str,
        in_scope: List[str],
        discovered_endpoints: List[Dict[str, str]],
        prior_candidates: List[Dict[str, Any]],
        workspace_path: str,
        stage_configs: Dict[str, StageRoutingConfig],
        tools: Dict[str, Any],
        actor_env: Dict[str, str],
        step_delay: float,
        max_turns: int = 6,
    ) -> List[Dict[str, Any]]:
        """Free-form autonomous security assessment phase running after structured VerumX8 skill waves."""
        safe_base = _normalize_target_url(target_url, in_scope)
        if not safe_base:
            return []

        worker_name = "autonomous-pentester"
        async with db_manager.session() as db:
            job = WaveJob(
                organization_id=runtime.organization_id,
                engagement_id=runtime.engagement_id,
                run_id=runtime.run_id,
                wave_number=2,
                worker_name=worker_name,
                stage_role="wave_hunter",
                target_path=safe_base,
                hunt_kind="autonomous-deep-audit",
                status="RUNNING",
            )
            db.add(job)
            await db.commit()
            await db.refresh(job)
            job_id = job.id

        await self.bus.publish(
            runtime.engagement_id,
            "wave_update",
            {
                "job_id": job_id,
                "worker_name": worker_name,
                "target_path": safe_base,
                "hunt_kind": "autonomous-deep-audit",
                "status": "RUNNING",
                "summary": "VerumX8 skill waves finished; starting free-form autonomous security assessment.",
            },
            run_id=runtime.run_id,
        )

        new_candidates: List[Dict[str, Any]] = []
        history: List[Dict[str, Any]] = []
        total_tokens = 0
        total_cost = 0.0
        last_provider = ""
        last_model = ""
        final_summary = ""
        last_tool_argv: List[str] = []
        last_tool_out: Dict[str, Any] = {}

        endpoint_sample = [
            f"{ep.get('method', 'GET')} {ep.get('path', '/')}"
            for ep in discovered_endpoints[:40]
            if isinstance(ep, dict)
        ]

        # Load Wave 1 summaries so autonomous-pentester immediately sees every lead (e.g. verbatim reflection, forms, APIs)
        wave1_leads: List[Dict[str, str]] = []
        try:
            async with db_manager.session() as db:
                w_rows = (
                    await db.execute(
                        select(WaveJob)
                        .where(WaveJob.run_id == runtime.run_id, WaveJob.wave_number == 1)
                        .order_by(WaveJob.started_at.asc())
                    )
                ).scalars().all()
                for wr in w_rows[:16]:
                    if wr.summary:
                        wave1_leads.append(
                            {
                                "path": wr.target_path,
                                "kind": wr.hunt_kind,
                                "summary": str(wr.summary)[:260],
                            }
                        )
        except _FATAL_PIPELINE_EXCEPTIONS:
            raise
        except Exception as exc:
            await self._log_recovered_error(runtime, "wave_hunter", "autonomous.load_wave1_leads", exc)

        for turn in range(1, max_turns + 1):
            await self._check_control(runtime, step_delay)
            is_final = turn == max_turns
            try:
                res = await self._invoke_stage_llm(
                    runtime,
                    "wave_hunter",
                    (
                        "You are an autonomous senior security researcher running in FREE-FORM mode after the structured "
                        "VerumX8 skill phase has completed. You have full shell access inside the dedicated Docker container "
                        "(verumx-runner: bash, python3, curl, httpx, katana, subfinder, /opt/sandbox/dom_inspector.py).\n"
                        "Think independently like a real pentester auditing an authorized scope:\n"
                        "- Review wave1_leads and surface_memory first — prioritize UNTESTED secondary endpoints and concrete anomalies "
                        "(e.g. XML parsing errors, reflected parameters, POST form actions, JS sinks, auth flows, or API routes). "
                        "Do NOT waste turns re-testing parameters that Wave 1 already confirmed as strictly validated.\n"
                        "- Keep tool_argv short and concise (under 250 chars) so JSON output is never truncated.\n"
                        "- NEVER fabricate findings. Only report a candidate when concrete proof exists in real tool output.\n"
                        "Respond ONLY in strict compact JSON using ONE of these actions:\n"
                        '1) {"action": "run_tool", "tool_argv": ["curl", "-i", "-sS", "..."], "rationale": "..."}\n'
                        '2) {"action": "report_candidate", "summary": "...", "continue": true|false, '
                        '"candidate": {"title": "...", "vulnerability_class": "...", "cwe_id": "CWE-...", '
                        '"severity": "critical|high|medium|low", "cvss_score": 7.5, "endpoint": "...", '
                        '"http_method": "GET|POST", "evidence": "...", "impact": "...", "remediation": "..."}}\n'
                        '3) {"action": "finish", "summary": "..."}'
                    ),
                    json.dumps(
                        {
                            "worker": worker_name,
                            "turn": turn,
                            "max_turns": max_turns,
                            "is_final_turn": is_final,
                            "target_url": safe_base,
                            "in_scope": in_scope,
                            "discovered_endpoints": endpoint_sample[:25],
                            "wave1_leads": wave1_leads,
                            "surface_memory": load_compact_surface_memory(workspace_path),
                            "dom_inspector_script": "/opt/sandbox/dom_inspector.py",
                            "oob_interactsh_available": bool(tools.get("interactsh_client")),
                            "prior_candidate_count": len(prior_candidates) + len(new_candidates),
                            "available_tools": tools,
                            "active_objective": runtime.active_objective,
                            "recent_turns": history[-3:],
                        }
                    ),
                    stage_configs,
                )

                total_tokens += int(res["tokens"])
                total_cost = round(total_cost + float(res["cost_usd"]), 6)
                last_provider = res["provider"]
                last_model = res["model_name"]
                parsed = res.get("parsed") or {}
                action = str(parsed.get("action") or "").lower()

                if action == "report_candidate" and isinstance(parsed.get("candidate"), dict) and last_tool_out:
                    cand_obj = parsed["candidate"]
                    hunt_obs_id = f"OBS-HUNT-{uuid.uuid4().hex[:8].upper()}"
                    await self._record_observation(
                        runtime=runtime,
                        engagement_slug=engagement_slug,
                        workspace_path=workspace_path,
                        role="hunt",
                        obs_id=hunt_obs_id,
                        payload={
                            "worker": worker_name,
                            "endpoint": cand_obj.get("endpoint") or safe_base,
                            "command": last_tool_argv,
                            "exit_code": last_tool_out.get("exit_code"),
                            "stdout_excerpt": str(last_tool_out.get("stdout", ""))[:1500],
                        },
                        has_verumx8=bool(tools.get("verumx8")),
                    )
                    new_candidates.append(
                        {
                            "target_path": str(cand_obj.get("endpoint") or safe_base),
                            "endpoint": str(cand_obj.get("endpoint") or safe_base),
                            "http_method": str(cand_obj.get("http_method") or "GET").upper(),
                            "hunt_kind": "autonomous-deep-audit",
                            "hunt_observation_id": hunt_obs_id,
                            "hunt_stdout": str(last_tool_out.get("stdout", ""))[:2000],
                            "reproduction_argv": last_tool_argv or ["curl", "-i", "-sS", "-m", "15", safe_base],
                            "candidate": cand_obj,
                        }
                    )
                    final_summary = str(parsed.get("summary") or cand_obj.get("title") or "")[:500]
                    if not bool(parsed.get("continue", False)) or is_final:
                        break
                    continue

                if action == "finish":
                    final_summary = str(parsed.get("summary") or res.get("content", ""))[:500]
                    break

                tool_argv = parsed.get("tool_argv")
                if isinstance(tool_argv, str) and tool_argv.strip():
                    tool_argv = ["bash", "-lc", tool_argv.strip()]
                elif isinstance(parsed.get("command"), str) and parsed["command"].strip():
                    tool_argv = ["bash", "-lc", parsed["command"].strip()]
                if not isinstance(tool_argv, list) or not all(isinstance(a, str) and a for a in tool_argv):
                    if is_final:
                        final_summary = str(parsed.get("summary") or res.get("content", ""))[:500]
                        break
                    # Do NOT abort on Turn 1 if JSON parse failed — run a real surface inspection step and continue
                    tool_argv = (
                        ["python3", "/opt/sandbox/dom_inspector.py", "--url", safe_base]
                        if turn == 1 and (tools.get("dom_inspector") or tools.get("playwright"))
                        else ["curl", "-i", "-sS", "-m", "15", safe_base]
                    )

                last_tool_argv = tool_argv
                tool_out = await self._run_sandbox_tool(
                    runtime,
                    engagement_slug,
                    "wave_hunter",
                    tool_argv,
                    timeout_seconds=90,
                    env_overrides=actor_env,
                )
                last_tool_out = tool_out
                history.append(
                    {
                        "turn": turn,
                        "rationale": str(parsed.get("rationale") or "")[:300],
                        "command": tool_argv,
                        "exit_code": tool_out.get("exit_code"),
                        "stdout": extract_smart_body_excerpt(str(tool_out.get("stdout", "")), max_chars=4500),
                        "stderr": str(tool_out.get("stderr", ""))[:800],
                    }
                )
            except _FATAL_PIPELINE_EXCEPTIONS:
                raise
            except Exception as exc:
                await self._log_recovered_error(runtime, "wave_hunter", f"{worker_name}.turn_{turn}", exc)
                history.append({"turn": turn, "error": f"{type(exc).__name__}: {exc}"[:300]})
                continue

        async with db_manager.session() as db:
            job = await db.get(WaveJob, job_id)
            if job:
                job.status = "COMPLETED"
                job.attempts = len(history) or 1
                job.provider = last_provider
                job.model_name = last_model
                job.tokens_used = total_tokens
                job.cost_usd = total_cost
                job.summary = final_summary or f"Autonomous audit completed ({len(history)} turns, {len(new_candidates)} candidate(s))."
                job.result_payload = {
                    "turns": len(history),
                    "candidates_found": len(new_candidates),
                }
                job.completed_at = datetime.now(timezone.utc)
            await db.commit()

        await self.bus.publish(
            runtime.engagement_id,
            "wave_update",
            {
                "job_id": job_id,
                "worker_name": worker_name,
                "target_path": safe_base,
                "hunt_kind": "autonomous-deep-audit",
                "status": "COMPLETED",
                "summary": final_summary or f"Completed {len(history)} autonomous turns ({len(new_candidates)} candidate(s)).",
            },
            run_id=runtime.run_id,
        )
        return new_candidates

    async def _run_replay_validation(
        self,
        runtime: RunRuntime,
        engagement_slug: str,
        workspace_path: str,
        candidates: List[Dict[str, Any]],
        stage_configs: Dict[str, StageRoutingConfig],
        tools: Dict[str, Any],
        actor_env: Dict[str, str],
    ) -> List[Dict[str, Any]]:
        replayed: List[Dict[str, Any]] = []
        for idx, item in enumerate(candidates, start=1):
            await self._check_control(runtime, 0.0)
            try:
                cand = item["candidate"]
                # Clean-room context: Replay Validator sees structured target + hunt OBS ID, never Hunter essay
                plan_res = await self._invoke_stage_llm(
                    runtime,
                    "replay_validator",
                    (
                        "Independent Step 2 Replay Validator. Respond ONLY in JSON: "
                        '{"replay_argv": ["..."], "expected_signal": "..."} '
                        "to independently verify the observation via verumx-runner. "
                        "Use curl for HTTP/API/metadata checks, or ['python3', '/opt/sandbox/dom_inspector.py', '--url', '<url>'] "
                        "for client-side DOM, JS library, or browser-rendered observations."
                    ),
                    json.dumps(
                        {
                            "endpoint": item["endpoint"],
                            "http_method": item["http_method"],
                            "vulnerability_class": cand.get("vulnerability_class", ""),
                            "hunt_observation_id": item["hunt_observation_id"],
                            "dom_inspector_available": bool(tools.get("dom_inspector") or tools.get("playwright")),
                        }
                    ),
                    stage_configs,
                )
                pjson = plan_res.get("parsed") or {}
                replay_argv = pjson.get("replay_argv")
                if not isinstance(replay_argv, list) or not all(isinstance(a, str) and a for a in replay_argv):
                    repro = item.get("reproduction_argv")
                    replay_argv = (
                        repro
                        if isinstance(repro, list) and all(isinstance(a, str) and a for a in repro)
                        else ["curl", "-i", "-sS", "-m", "15", "-X", item["http_method"], item["endpoint"]]
                    )

                replay_out = await self._run_sandbox_tool(
                    runtime,
                    engagement_slug,
                    "replay_validator",
                    replay_argv,
                    timeout_seconds=60,
                    env_overrides=actor_env,
                )

                eval_res = await self._invoke_stage_llm(
                    runtime,
                    "replay_validator",
                    (
                        "Determine strictly from the real replay output whether the claim reproduced. "
                        'Respond ONLY in JSON: {"reproduced": true|false, "summary": "...", "observed_response": {"status_code": 200, "headers": {}, "body": "..."}}'
                    ),
                    json.dumps(
                        {
                            "endpoint": item["endpoint"],
                            "command": replay_argv,
                            "exit_code": replay_out.get("exit_code"),
                            "blocked": replay_out.get("blocked", False),
                            "stdout": extract_smart_body_excerpt(str(replay_out.get("stdout", "")), max_chars=4500),
                            "stderr": str(replay_out.get("stderr", ""))[:1000],
                        }
                    ),
                    stage_configs,
                )
                ejson = eval_res.get("parsed") or {}
                if bool(ejson.get("reproduced")) and not bool(replay_out.get("blocked")):
                    replay_obs_id = f"OBS-REPLAY-{uuid.uuid4().hex[:8].upper()}"
                    await self._record_observation(
                        runtime=runtime,
                        engagement_slug=engagement_slug,
                        workspace_path=workspace_path,
                        role="replay",
                        obs_id=replay_obs_id,
                        payload={
                            "endpoint": item["endpoint"],
                            "hunt_observation_id": item["hunt_observation_id"],
                            "command": replay_argv,
                            "exit_code": replay_out.get("exit_code"),
                            "stdout_excerpt": str(replay_out.get("stdout", ""))[:1500],
                        },
                        has_verumx8=bool(tools.get("verumx8")),
                    )
                    replayed.append(
                        {
                            **item,
                            "replay_observation_id": replay_obs_id,
                            "replay_stdout": str(replay_out.get("stdout", ""))[:2000],
                            "replay_command": replay_argv,
                            "replay_summary": str(ejson.get("summary") or eval_res.get("content", "")),
                            "observed_response": ejson.get("observed_response") if isinstance(ejson.get("observed_response"), dict) else {},
                        }
                    )
            except _FATAL_PIPELINE_EXCEPTIONS:
                raise
            except Exception as exc:
                await self._log_recovered_error(runtime, "replay_validator", f"replay.candidate_{idx}", exc)
                continue
        return replayed

    async def _run_critic_gate(
        self,
        runtime: RunRuntime,
        replayed: List[Dict[str, Any]],
        stage_configs: Dict[str, StageRoutingConfig],
    ) -> int:
        verified_count = 0
        for idx, item in enumerate(replayed, start=1):
            await self._check_control(runtime, 0.0)
            try:
                cand = item["candidate"]
                replay_prof = extract_http_surface_profile(item.get("replay_stdout", ""), item["endpoint"])
                critic_res = await self._invoke_stage_llm(
                    runtime,
                    "critic",
                    (
                        "Independent Critic Gate. Audit claim strictly from real hunt + replay observations. "
                        "Reject any claim caused by a WAF block page, Soft-404 template, or missing proof. "
                        'Respond ONLY in JSON: {"verdict": "SURVIVES"|"REJECTED", "rationale": "..."}'
                    ),
                    json.dumps(
                        {
                            "title": cand.get("title", ""),
                            "vulnerability_class": cand.get("vulnerability_class", ""),
                            "endpoint": item["endpoint"],
                            "hunt_observation_id": item["hunt_observation_id"],
                            "hunt_output_excerpt": item.get("hunt_stdout", "")[:1500],
                            "replay_observation_id": item["replay_observation_id"],
                            "replay_output_excerpt": item.get("replay_stdout", "")[:1500],
                            "replay_waf_detected": replay_prof.get("waf_detected", False),
                            "replay_soft_404_detected": replay_prof.get("soft_404_detected", False),
                        }
                    ),
                    stage_configs,
                )
                cjson = critic_res.get("parsed") or {}
                verdict = str(cjson.get("verdict") or "REJECTED").strip().upper()
                if verdict not in {"SURVIVES", "REJECTED"}:
                    verdict = "REJECTED"

                allowed, gate_reason = promote_finding_gate(
                    item["hunt_observation_id"],
                    item["replay_observation_id"],
                    verdict,
                )

                actor_a_req = cand.get("actor_a_request") if isinstance(cand.get("actor_a_request"), dict) else {}
                actor_a_resp = cand.get("actor_a_response") if isinstance(cand.get("actor_a_response"), dict) else {}
                actor_b_req = cand.get("actor_b_request") if isinstance(cand.get("actor_b_request"), dict) else {
                    "method": item["http_method"],
                    "url": item["endpoint"],
                    "headers": {},
                    "body": "",
                }
                actor_b_resp = (
                    cand.get("actor_b_response")
                    if isinstance(cand.get("actor_b_response"), dict) and cand.get("actor_b_response")
                    else item.get("observed_response") or {"status_code": 200, "headers": {}, "body": item.get("replay_stdout", "")[:1000]}
                )

                title = str(cand.get("title") or f"Verified Issue on {item['target_path']}")[:300]
                severity = str(cand.get("severity") or "medium").lower()
                if severity not in {"critical", "high", "medium", "low", "info"}:
                    severity = "medium"

                async with db_manager.session() as db:
                    finding = Finding(
                        organization_id=runtime.organization_id,
                        engagement_id=runtime.engagement_id,
                        run_id=runtime.run_id,
                        title=title,
                        vulnerability_class=str(cand.get("vulnerability_class") or "Security Misconfiguration"),
                        cwe_id=str(cand.get("cwe_id") or "CWE-200"),
                        severity=severity,
                        cvss_score=float(cand.get("cvss_score") or 5.0),
                        cvss_vector=str(cand.get("cvss_vector") or "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N"),
                        status="verified" if allowed else "rejected",
                        critic_verdict=verdict,
                        hunt_observation_id=item["hunt_observation_id"],
                        replay_observation_id=item["replay_observation_id"],
                        endpoint=item["endpoint"],
                        http_method=item["http_method"],
                        description=str(cand.get("description") or ""),
                        impact=str(cand.get("impact") or ""),
                        remediation=str(cand.get("remediation") or ""),
                        reproduction_steps=list(cand.get("reproduction_steps") or []),
                        actor_a_request=actor_a_req,
                        actor_a_response=actor_a_resp,
                        actor_b_request=actor_b_req,
                        actor_b_response=actor_b_resp,
                        evidence_metadata={
                            "gate_result": gate_reason,
                            "critic_rationale": str(cjson.get("rationale") or ""),
                            "replay_command": item.get("replay_command", []),
                        },
                    )
                    db.add(finding)
                    await db.commit()
                    await db.refresh(finding)
                    finding_id = finding.id

                if allowed:
                    verified_count += 1
                    await self.bus.publish(
                        runtime.engagement_id,
                        "finding_verified",
                        {
                            "finding_id": finding_id,
                            "title": title,
                            "severity": severity,
                            "hunt_observation_id": item["hunt_observation_id"],
                            "replay_observation_id": item["replay_observation_id"],
                            "critic_verdict": verdict,
                        },
                        run_id=runtime.run_id,
                    )
            except _FATAL_PIPELINE_EXCEPTIONS:
                raise
            except Exception as exc:
                await self._log_recovered_error(runtime, "critic", f"critic.candidate_{idx}", exc)
                continue
        return verified_count

    async def pause_run(self, engagement_id: str, reason: str = "Operator paused") -> Dict[str, Any]:
        runtime = self._runtimes.get(engagement_id)
        if runtime is None:
            async with db_manager.session() as db:
                eng = await db.get(Engagement, engagement_id)
                if not eng:
                    raise ValueError("Engagement not found")
                eng.status = OrchestratorState.PAUSED.value
                await db.commit()
            return {"engagement_id": engagement_id, "state": OrchestratorState.PAUSED.value}

        runtime.paused_event.clear()
        if runtime.state not in {
            OrchestratorState.PAUSED,
            OrchestratorState.COMPLETED,
            OrchestratorState.KILLED,
            OrchestratorState.FAILED,
        }:
            await self._transition(runtime, OrchestratorState.PAUSED, reason)
        return {"engagement_id": engagement_id, "run_id": runtime.run_id, "state": runtime.state.value}

    async def resume_run(self, engagement_id: str) -> Dict[str, Any]:
        runtime = self._runtimes.get(engagement_id)
        if runtime is None:
            raise ValueError("No active paused run for engagement")
        if runtime.killed:
            raise ValueError("Cannot resume a KILLED engagement run")
        if runtime.state == OrchestratorState.PAUSED:
            await self._transition(runtime, runtime.resume_state, "Operator resumed")
        runtime.paused_event.set()
        return {"engagement_id": engagement_id, "run_id": runtime.run_id, "state": runtime.state.value}

    async def switch_step(
        self, engagement_id: str, step: str, reason: str = "Manual operator step switch"
    ) -> Dict[str, Any]:
        normalized = step.strip().upper().replace(" ", "_")
        if normalized in {"1", "STEP1", "STEP_1"}:
            normalized = "STEP_1"
            target_state = OrchestratorState.STEP1_WAVE_HUNT
        elif normalized in {"2", "STEP2", "STEP_2"}:
            normalized = "STEP_2"
            target_state = OrchestratorState.STEP2_REPLAY_VERIFY
        else:
            raise ValueError("step must be STEP_1 or STEP_2")

        runtime = self._runtimes.get(engagement_id)
        if runtime is not None and not runtime.killed:
            if target_state in ALLOWED_TRANSITIONS.get(runtime.state, set()):
                await self._transition(runtime, target_state, reason)
            else:
                runtime.step_mode = normalized
                await self.bus.publish(
                    engagement_id,
                    "state_transition",
                    {"from": runtime.state.value, "to": runtime.state.value, "step_mode": normalized, "reason": reason},
                    run_id=runtime.run_id,
                )

        async with db_manager.session() as db:
            eng = await db.get(Engagement, engagement_id)
            if not eng:
                raise ValueError("Engagement not found")
            eng.current_step = normalized
            db.add(
                AuditLog(
                    organization_id=eng.organization_id,
                    engagement_id=engagement_id,
                    action="orchestrator.step_switch",
                    severity="info",
                    message=f"Switched engagement to {normalized}: {reason}",
                    details={"step": normalized, "reason": reason},
                )
            )
            await db.commit()

        return {
            "engagement_id": engagement_id,
            "current_step": normalized,
            "state": runtime.state.value if runtime else target_state.value,
        }

    async def inject_objective(
        self,
        engagement_id: str,
        organization_id: str,
        objective: str,
        stage_role: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Inject or update a manual Custom Objective BEFORE or DURING an active run."""
        runtime = self._runtimes.get(engagement_id)
        if runtime is not None:
            if stage_role:
                runtime.stage_objectives[stage_role] = objective
            else:
                runtime.active_objective = objective

        async with db_manager.session() as db:
            eng = await db.get(Engagement, engagement_id)
            if not eng or eng.organization_id != organization_id:
                raise ValueError("Engagement not found")

            if stage_role:
                res = await db.execute(
                    select(StageConfig).where(
                        StageConfig.engagement_id == engagement_id,
                        StageConfig.stage_role == stage_role,
                    )
                )
                sc = res.scalar_one_or_none()
                if sc is None:
                    defaults = DEFAULT_STAGE_MATRIX.get(stage_role, DEFAULT_STAGE_MATRIX["coordinator"])
                    sc = StageConfig(
                        organization_id=organization_id,
                        engagement_id=engagement_id,
                        stage_role=stage_role,
                        provider=defaults["provider"],
                        model_name=defaults["model_name"],
                        temperature=defaults["temperature"],
                        max_tokens=defaults["max_tokens"],
                        budget_cap_usd=defaults["budget_cap_usd"],
                        custom_objective=objective,
                    )
                    db.add(sc)
                else:
                    sc.custom_objective = objective
            else:
                eng.custom_objective = objective
                if runtime:
                    run = await db.get(Run, runtime.run_id)
                    if run:
                        run.active_objective = objective

            db.add(
                AuditLog(
                    organization_id=organization_id,
                    engagement_id=engagement_id,
                    action="orchestrator.objective_injected",
                    severity="info",
                    message=f"Manual objective injected ({stage_role or 'global'})",
                    details={"stage_role": stage_role or "global", "objective": objective},
                )
            )
            await db.commit()

        await self.bus.publish(
            engagement_id,
            "objective_injected",
            {
                "stage_role": stage_role or "global",
                "objective": objective,
                "live_run_active": runtime is not None and not runtime.killed,
            },
            run_id=runtime.run_id if runtime else None,
        )
        await sync_live_state_async(organization_id, engagement_id)
        return {
            "engagement_id": engagement_id,
            "stage_role": stage_role or "global",
            "objective": objective,
            "applied_to_live_run": runtime is not None and not runtime.killed,
        }

    async def kill_engagement(
        self, engagement_id: str, organization_id: str, reason: str = "Emergency Kill-Switch activated"
    ) -> Dict[str, Any]:
        """Instant Emergency Kill-Switch: cancels workers, kills Safety Proxy & Sandbox subprocesses, sets KILLED."""
        runtime = self._runtimes.get(engagement_id)
        cancelled_workers = 0
        if runtime is not None:
            runtime.killed = True
            runtime.paused_event.set()
            for wt in list(runtime.worker_tasks):
                if not wt.done():
                    wt.cancel()
                    cancelled_workers += 1
            if runtime.task and not runtime.task.done():
                runtime.task.cancel()
            runtime.state = OrchestratorState.KILLED

        proxy_cb = self._kill_proxy_callback or self.proxy_client.kill
        try:
            proxy_result = await proxy_cb(engagement_id)
        except Exception as exc:
            proxy_result = {"ok": False, "error": str(exc)}

        sandbox_cb = self._kill_sandbox_callback or self.sandbox.kill
        try:
            sandbox_result = await sandbox_cb(engagement_id)
        except Exception as exc:
            sandbox_result = {"ok": False, "error": str(exc)}

        async with db_manager.session() as db:
            eng = await db.get(Engagement, engagement_id)
            if not eng or eng.organization_id != organization_id:
                raise ValueError("Engagement not found")
            eng.status = OrchestratorState.KILLED.value
            if runtime:
                run = await db.get(Run, runtime.run_id)
                if run:
                    run.state = OrchestratorState.KILLED.value
                    run.ended_at = datetime.now(timezone.utc)
                    run.error_message = reason
            db.add(
                AuditLog(
                    organization_id=organization_id,
                    engagement_id=engagement_id,
                    action="orchestrator.kill_switch",
                    severity="critical",
                    message=reason,
                    details={
                        "cancelled_workers": cancelled_workers,
                        "proxy_kill_result": proxy_result,
                        "sandbox_kill_result": sandbox_result,
                    },
                )
            )
            await db.commit()

        await self.bus.publish(
            engagement_id,
            "kill_switch",
            {
                "state": OrchestratorState.KILLED.value,
                "reason": reason,
                "cancelled_workers": cancelled_workers,
                "proxy_kill_result": proxy_result,
                "sandbox_kill_result": sandbox_result,
            },
            run_id=runtime.run_id if runtime else None,
        )
        await sync_live_state_async(organization_id, engagement_id)
        return {
            "engagement_id": engagement_id,
            "state": OrchestratorState.KILLED.value,
            "cancelled_workers": cancelled_workers,
            "proxy_kill_result": proxy_result,
            "sandbox_kill_result": sandbox_result,
        }

    async def _mark_failed(self, runtime: RunRuntime, error_message: str) -> None:
        runtime.state = OrchestratorState.FAILED
        async with db_manager.session() as db:
            run = await db.get(Run, runtime.run_id)
            eng = await db.get(Engagement, runtime.engagement_id)
            if run:
                run.state = OrchestratorState.FAILED.value
                run.error_message = error_message
                run.ended_at = datetime.now(timezone.utc)
            if eng:
                eng.status = OrchestratorState.FAILED.value
            db.add(
                AuditLog(
                    organization_id=runtime.organization_id,
                    engagement_id=runtime.engagement_id,
                    action="orchestrator.failed",
                    severity="error",
                    message=error_message,
                    details={"run_id": runtime.run_id},
                )
            )
            await db.commit()
        await self.bus.publish(
            runtime.engagement_id,
            "state_transition",
            {"from": None, "to": OrchestratorState.FAILED.value, "error": error_message},
            run_id=runtime.run_id,
        )
        await sync_live_state_async(runtime.organization_id, runtime.engagement_id)


orchestrator = TwoStepOrchestrator()
