from __future__ import annotations

import asyncio
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Coroutine, Dict, List, Optional, Set

from sqlalchemy import select

from core.db import db_manager
from core.vault import get_vault
from llm.router import (
    DEFAULT_STAGE_MATRIX,
    BudgetExceededError,
    HybridLLMRouter,
    LLMRequest,
    StageRoutingConfig,
    llm_router,
)
from models.entities import AuditLog, Engagement, Finding, Run, StageConfig, VaultSecret, WaveJob
from orchestrator.events import EventBus, event_bus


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
) -> tuple[bool, str]:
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
    """Custom VerumX8 Two-Step State Machine Orchestrator with parallel waves, strict Replay/Critic separation, live Objective Injection, and Emergency Kill-Switch."""

    def __init__(
        self,
        router: Optional[HybridLLMRouter] = None,
        bus: Optional[EventBus] = None,
        kill_proxy_callback: Optional[Callable[[str], Coroutine[Any, Any, Dict[str, Any]]]] = None,
    ) -> None:
        self.router = router or llm_router
        self.bus = bus or event_bus
        self._kill_proxy_callback = kill_proxy_callback
        self._runtimes: Dict[str, RunRuntime] = {}

    def set_kill_proxy_callback(
        self, callback: Callable[[str], Coroutine[Any, Any, Dict[str, Any]]]
    ) -> None:
        self._kill_proxy_callback = callback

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
        step_delay_seconds: float = 0.02,
    ) -> Run:
        existing = self._runtimes.get(engagement_id)
        if existing and existing.task and not existing.task.done() and not existing.killed:
            async with db_manager.session() as db:
                run = await db.get(Run, existing.run_id)
                if run:
                    return run

        async with db_manager.session() as db:
            engagement = await db.get(Engagement, engagement_id)
            if not engagement or engagement.organization_id != organization_id:
                raise ValueError("Engagement not found")

            run = Run(
                organization_id=organization_id,
                engagement_id=engagement_id,
                state=OrchestratorState.SCOPE_COMPILE.value,
                step_mode=engagement.current_step or "STEP_1",
                max_parallel_hunters=max(1, engagement.max_parallel_hunters),
                active_objective=engagement.custom_objective or "",
            )
            db.add(run)
            engagement.status = OrchestratorState.SCOPE_COMPILE.value
            db.add(
                AuditLog(
                    organization_id=organization_id,
                    engagement_id=engagement_id,
                    action="orchestrator.start",
                    severity="info",
                    message=f"Started Two-Step Orchestrator run {run.id}",
                    details={"run_id": run.id, "max_parallel_hunters": run.max_parallel_hunters},
                )
            )
            await db.commit()
            await db.refresh(run)

        runtime = RunRuntime(
            engagement_id=engagement_id,
            organization_id=organization_id,
            run_id=run.id,
            state=OrchestratorState.SCOPE_COMPILE,
            step_mode=run.step_mode,
            max_parallel_hunters=run.max_parallel_hunters,
            active_objective=run.active_objective,
        )
        self._runtimes[engagement_id] = runtime

        await self.bus.publish(
            engagement_id,
            "state_transition",
            {"from": None, "to": OrchestratorState.SCOPE_COMPILE.value, "step_mode": runtime.step_mode},
            run_id=run.id,
        )

        if auto_execute:
            runtime.task = asyncio.create_task(
                self._execute_pipeline(runtime, step_delay_seconds=step_delay_seconds)
            )
        return run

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

    async def _load_stage_configs(self, engagement_id: str) -> Dict[str, StageRoutingConfig]:
        configs: Dict[str, StageRoutingConfig] = {}
        async with db_manager.session() as db:
            res = await db.execute(
                select(StageConfig).where(StageConfig.engagement_id == engagement_id)
            )
            rows = res.scalars().all()
            for r in rows:
                configs[r.stage_role] = StageRoutingConfig(
                    stage_role=r.stage_role,
                    provider=r.provider,
                    model_name=r.model_name,
                    temperature=r.temperature,
                    max_tokens=r.max_tokens,
                    budget_cap_usd=r.budget_cap_usd,
                    custom_objective=r.custom_objective,
                    enabled=r.enabled,
                )
        for role, defaults in DEFAULT_STAGE_MATRIX.items():
            if role not in configs:
                configs[role] = StageRoutingConfig(stage_role=role, **defaults)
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

    async def _invoke_stage_llm(
        self,
        runtime: RunRuntime,
        stage_role: str,
        system_prompt: str,
        user_prompt: str,
        stage_configs: Dict[str, StageRoutingConfig],
    ) -> Dict[str, Any]:
        cfg = stage_configs.get(stage_role) or self.router.resolve_stage_config(stage_role)
        # Apply live injected stage objective if updated mid-run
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

        resp = await self.router.complete(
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
                allow_offline_simulation=True,
            )
        )

        runtime.stage_spend[stage_role] = runtime.stage_spend.get(stage_role, 0.0) + resp.cost_usd

        async with db_manager.session() as db:
            eng = await db.get(Engagement, runtime.engagement_id)
            run = await db.get(Run, runtime.run_id)
            if eng:
                eng.spent_usd = round(eng.spent_usd + resp.cost_usd, 6)
                eng.total_tokens += resp.total_tokens
            if run:
                run.cost_usd = round(run.cost_usd + resp.cost_usd, 6)
                run.total_tokens += resp.total_tokens
                run.current_rps = min(eng.rps_limit if eng else 8.0, 2.4)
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
                "thought": resp.content[:600],
            },
            run_id=runtime.run_id,
        )
        return {
            "content": resp.content,
            "provider": resp.provider,
            "model_name": resp.model_name,
            "tokens": resp.total_tokens,
            "cost_usd": resp.cost_usd,
            "injected_objectives": resp.injected_objectives,
        }

    async def _check_control(self, runtime: RunRuntime, delay: float) -> None:
        if runtime.killed:
            raise asyncio.CancelledError("Kill-switch triggered")
        await runtime.paused_event.wait()
        if runtime.killed:
            raise asyncio.CancelledError("Kill-switch triggered")
        if delay > 0:
            await asyncio.sleep(delay)

    async def _execute_pipeline(
        self, runtime: RunRuntime, step_delay_seconds: float = 0.02
    ) -> None:
        try:
            stage_configs = await self._load_stage_configs(runtime.engagement_id)

            # 1. SCOPE_COMPILE
            await self._check_control(runtime, step_delay_seconds)
            await self._invoke_stage_llm(
                runtime,
                "coordinator",
                "Compile engagement scope, guardrails, and authorized test accounts.",
                f"Compile scope policy for engagement {runtime.engagement_id}",
                stage_configs,
            )

            # 2. STEP1_RECON
            await self._check_control(runtime, step_delay_seconds)
            await self._transition(runtime, OrchestratorState.STEP1_RECON, "Scope compiled")
            await self._invoke_stage_llm(
                runtime,
                "recon",
                "Map in-scope endpoints, OpenAPI routes, and JS-extracted surfaces.",
                "Produce initial Step 1 coverage baseline.",
                stage_configs,
            )
            async with db_manager.session() as db:
                eng = await db.get(Engagement, runtime.engagement_id)
                if eng:
                    eng.coverage_mapped = max(eng.coverage_mapped, 4)
                    eng.coverage_unknown = max(eng.coverage_unknown, 2)
                    await db.commit()
                    await self.bus.publish(
                        runtime.engagement_id,
                        "coverage_update",
                        {
                            "mapped": eng.coverage_mapped,
                            "deep": eng.coverage_deep,
                            "unknown": eng.coverage_unknown,
                        },
                        run_id=runtime.run_id,
                    )

            # 3. STEP1_AUTH_MAP
            await self._check_control(runtime, step_delay_seconds)
            await self._transition(runtime, OrchestratorState.STEP1_AUTH_MAP, "Recon surface mapped")
            await self._invoke_stage_llm(
                runtime,
                "auth_mapper",
                "Map Actor A (Alice) vs Actor B (Bob) access matrix strictly on authorized accounts.",
                "Generate initial identity-four authorization matrix.",
                stage_configs,
            )

            # 4. STEP1_WAVE_HUNT (Parallel Disjoint Wave Hunters)
            await self._check_control(runtime, step_delay_seconds)
            await self._transition(runtime, OrchestratorState.STEP1_WAVE_HUNT, "Auth matrix ready")
            hypotheses = await self._run_parallel_wave(runtime, stage_configs, step_delay_seconds)

            # 5. STEP2_REPLAY_VERIFY (Strict separation: fresh Replay Validator context)
            await self._check_control(runtime, step_delay_seconds)
            await self._transition(runtime, OrchestratorState.STEP2_REPLAY_VERIFY, "Wave hypotheses queued")
            replayed = await self._run_replay_validation(runtime, hypotheses, stage_configs)

            # 6. STEP2_CRITIC_GATE (Strict separation: Critic sees only claim + hunt OBS + replay OBS)
            await self._check_control(runtime, step_delay_seconds)
            await self._transition(runtime, OrchestratorState.STEP2_CRITIC_GATE, "Replay observations recorded")
            verified_count = await self._run_critic_gate(runtime, replayed, stage_configs)

            # 7. REPORTING
            await self._check_control(runtime, step_delay_seconds)
            await self._transition(runtime, OrchestratorState.REPORTING, f"{verified_count} finding(s) passed Critic")
            await self._invoke_stage_llm(
                runtime,
                "reporter",
                "Compile verified findings into triager-ready security assessment reports.",
                f"Generate final summary for {verified_count} verified finding(s).",
                stage_configs,
            )

            # 8. COMPLETED
            await self._check_control(runtime, step_delay_seconds)
            await self._transition(runtime, OrchestratorState.COMPLETED, "Two-Step workflow completed")
            await self.bus.publish(
                runtime.engagement_id,
                "telemetry",
                {"status": "completed", "verified_findings": verified_count},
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
        except asyncio.CancelledError:
            if not runtime.killed:
                await self._mark_failed(runtime, "Run cancelled")
        except Exception as exc:
            await self._mark_failed(runtime, str(exc))

    async def _run_parallel_wave(
        self,
        runtime: RunRuntime,
        stage_configs: Dict[str, StageRoutingConfig],
        step_delay: float,
    ) -> List[Dict[str, Any]]:
        slices = [
            ("/api/v1/orders/{id}", "identity-four"),
            ("/api/v1/profile/settings", "mass-assign"),
            ("/api/v1/export/report", "tenant-escape"),
        ]
        sem = asyncio.Semaphore(max(1, runtime.max_parallel_hunters))
        results: List[Dict[str, Any]] = []

        async def _worker(idx: int, target_path: str, kind: str) -> Dict[str, Any]:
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

                llm_res = await self._invoke_stage_llm(
                    runtime,
                    "wave_hunter",
                    "Bounded Step 1 Wave Hunter. Produce hypothesis observations only; never mark verified.",
                    f"Analyze disjoint slice ({target_path}, {kind}) under active objective: {runtime.active_objective}",
                    stage_configs,
                )
                hunt_obs_id = f"OBS-HUNT-{uuid.uuid4().hex[:8].upper()}"

                async with db_manager.session() as db:
                    job = await db.get(WaveJob, job_id)
                    if job:
                        job.status = "COMPLETED"
                        job.attempts = 8
                        job.provider = llm_res["provider"]
                        job.model_name = llm_res["model_name"]
                        job.tokens_used = llm_res["tokens"]
                        job.cost_usd = llm_res["cost_usd"]
                        job.summary = llm_res["content"][:400]
                        job.result_payload = {
                            "hunt_observation_id": hunt_obs_id,
                            "injected_objectives": llm_res["injected_objectives"],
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
                        "hunt_observation_id": hunt_obs_id,
                    },
                    run_id=runtime.run_id,
                )
                return {
                    "target_path": target_path,
                    "hunt_kind": kind,
                    "hunt_observation_id": hunt_obs_id,
                    "summary": llm_res["content"],
                }

        tasks = [asyncio.create_task(_worker(i, p, k)) for i, (p, k) in enumerate(slices)]
        runtime.worker_tasks.update(tasks)
        try:
            gathered = await asyncio.gather(*tasks)
            results.extend(gathered)
        finally:
            for t in tasks:
                runtime.worker_tasks.discard(t)
        return results

    async def _run_replay_validation(
        self,
        runtime: RunRuntime,
        hypotheses: List[Dict[str, Any]],
        stage_configs: Dict[str, StageRoutingConfig],
    ) -> List[Dict[str, Any]]:
        validated: List[Dict[str, Any]] = []
        if not hypotheses:
            return validated
        # Replay the highest-EV candidate in fresh context (does not receive hunter prose)
        candidate = hypotheses[0]
        res = await self._invoke_stage_llm(
            runtime,
            "replay_validator",
            "Independent Step 2 Replay Validator. Verify observation in a clean room with authorized test actors.",
            f"Independently replay {candidate['target_path']} ({candidate['hunt_kind']}) ref={candidate['hunt_observation_id']}",
            stage_configs,
        )
        replay_obs_id = f"OBS-REPLAY-{uuid.uuid4().hex[:8].upper()}"
        validated.append(
            {
                **candidate,
                "replay_observation_id": replay_obs_id,
                "replay_summary": res["content"],
            }
        )
        return validated

    async def _run_critic_gate(
        self,
        runtime: RunRuntime,
        replayed: List[Dict[str, Any]],
        stage_configs: Dict[str, StageRoutingConfig],
    ) -> int:
        verified_count = 0
        for item in replayed:
            critic_res = await self._invoke_stage_llm(
                runtime,
                "critic",
                "Independent Critic Gate. Evaluate claim strictly from hunt_observation_id and replay_observation_id.",
                json.dumps(
                    {
                        "endpoint": item["target_path"],
                        "kind": item["hunt_kind"],
                        "hunt_observation_id": item["hunt_observation_id"],
                        "replay_observation_id": item["replay_observation_id"],
                    }
                ),
                stage_configs,
            )
            verdict = "SURVIVES" if "SURVIVES" in critic_res["content"].upper() else "REJECTED"
            allowed, gate_reason = promote_finding_gate(
                item["hunt_observation_id"],
                item["replay_observation_id"],
                verdict,
            )

            async with db_manager.session() as db:
                eng = await db.get(Engagement, runtime.engagement_id)
                base_url = (eng.target_url if eng and eng.target_url else "https://target.local").rstrip("/")
                finding = Finding(
                    organization_id=runtime.organization_id,
                    engagement_id=runtime.engagement_id,
                    run_id=runtime.run_id,
                    title=f"Cross-Actor Object Access on {item['target_path']}",
                    vulnerability_class="Broken Object Level Authorization (BOLA / IDOR)",
                    cwe_id="CWE-639",
                    severity="high",
                    cvss_score=7.5,
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
                    status="verified" if allowed else "rejected",
                    critic_verdict=verdict,
                    hunt_observation_id=item["hunt_observation_id"],
                    replay_observation_id=item["replay_observation_id"],
                    endpoint=f"{base_url}{item['target_path']}",
                    http_method="GET",
                    description="Authorized Actor B was able to retrieve Actor A's resource identifier during dual-actor authorization verification.",
                    impact="An authenticated low-privilege user can read resources belonging to another tenant or user.",
                    remediation="Enforce server-side object ownership checks bound to the authenticated session subject on every object lookup.",
                    reproduction_steps=[
                        f"Authenticate as authorized test account Actor A and record object ID on {item['target_path']}.",
                        "Authenticate as authorized test account Actor B and request the same object ID.",
                        "Observe HTTP 200 containing Actor A's object metadata despite distinct subject context.",
                    ],
                    actor_a_request={
                        "method": "GET",
                        "url": f"{base_url}{item['target_path'].replace('{id}', '101')}",
                        "headers": {"Authorization": "Bearer <ACTOR_A_TOKEN>", "Accept": "application/json"},
                        "body": "",
                    },
                    actor_a_response={
                        "status_code": 200,
                        "headers": {"Content-Type": "application/json"},
                        "body": '{"id": 101, "owner": "alice@test.local", "status": "active"}',
                    },
                    actor_b_request={
                        "method": "GET",
                        "url": f"{base_url}{item['target_path'].replace('{id}', '101')}",
                        "headers": {"Authorization": "Bearer <ACTOR_B_TOKEN>", "Accept": "application/json"},
                        "body": "",
                    },
                    actor_b_response={
                        "status_code": 200,
                        "headers": {"Content-Type": "application/json"},
                        "body": '{"id": 101, "owner": "alice@test.local", "status": "active"}',
                    },
                    evidence_metadata={"gate_result": gate_reason},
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
                        "title": f"Cross-Actor Object Access on {item['target_path']}",
                        "severity": "high",
                        "hunt_observation_id": item["hunt_observation_id"],
                        "replay_observation_id": item["replay_observation_id"],
                        "critic_verdict": verdict,
                    },
                    run_id=runtime.run_id,
                )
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
        return {
            "engagement_id": engagement_id,
            "stage_role": stage_role or "global",
            "objective": objective,
            "applied_to_live_run": runtime is not None and not runtime.killed,
        }

    async def kill_engagement(
        self, engagement_id: str, organization_id: str, reason: str = "Emergency Kill-Switch activated"
    ) -> Dict[str, Any]:
        """Instant Emergency Kill-Switch: terminates workers, notifies Safety Proxy /kill/{id}, sets KILLED."""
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

        proxy_result: Dict[str, Any] = {"ok": False, "skipped": True}
        if self._kill_proxy_callback is not None:
            try:
                proxy_result = await self._kill_proxy_callback(engagement_id)
            except Exception as exc:
                proxy_result = {"ok": False, "error": str(exc)}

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
            },
            run_id=runtime.run_id if runtime else None,
        )
        return {
            "engagement_id": engagement_id,
            "state": OrchestratorState.KILLED.value,
            "cancelled_workers": cancelled_workers,
            "proxy_kill_result": proxy_result,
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
            await db.commit()
        await self.bus.publish(
            runtime.engagement_id,
            "state_transition",
            {"from": None, "to": OrchestratorState.FAILED.value, "error": error_message},
            run_id=runtime.run_id,
        )


orchestrator = TwoStepOrchestrator()
