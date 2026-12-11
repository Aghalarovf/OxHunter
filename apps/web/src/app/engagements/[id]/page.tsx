"use client";

import React, { use, useEffect, useState } from "react";
import Link from "next/link";
import {
  Activity,
  AlertOctagon,
  Cpu,
  GitBranch,
  Grid3X3,
  Pause,
  Play,
  Radio,
  Send,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Users,
} from "lucide-react";
import { AppShell } from "@/components/AppShell";
import { PhaseBadge } from "@/components/StatusBadges";
import { AttackSurfaceGraph } from "@/components/mission/AttackSurfaceGraph";
import { CoverageAuthMatrix } from "@/components/mission/CoverageAuthMatrix";
import { TrafficOxBurpFeed } from "@/components/mission/TrafficOxBurpFeed";
import { DualActorHealth } from "@/components/mission/DualActorHealth";
import { useI18n } from "@/lib/i18n";
import {
  controlEngagementAction,
  createEngagementWebSocket,
  fetchEngagementBundle,
  injectLiveObjective,
  switchEngagementStep,
} from "@/lib/api";
import {
  DEMO_ENGAGEMENT_DETAIL,
  DEMO_GRAPH,
  DEMO_MATRIX,
  DEMO_OXBURP_JS,
  DEMO_REASONING_STREAM,
  DEMO_SESSIONS,
  DEMO_TRAFFIC,
  DEMO_WAVES,
} from "@/lib/demo-data";
import { STAGE_ROLES_ORDER } from "@/lib/models-catalog";
import type {
  ActorSessionHealth,
  AuthMatrixRow,
  EngagementDetail,
  OxBurpJsEntry,
  ReasoningEvent,
  StageRole,
  SurfaceGraphData,
  TrafficRecord,
  WaveWorker,
} from "@/lib/types";
import { cn, formatCompactNumber, formatCurrency } from "@/lib/utils";

type MissionTab = "graph" | "matrix" | "traffic" | "sessions";

export default function LiveMissionControlPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = use(params);
  const { t, tDynamic } = useI18n();

  const [apiLive, setApiLive] = useState(false);
  const [wsLive, setWsLive] = useState(false);
  const [detail, setDetail] = useState<EngagementDetail>({ ...DEMO_ENGAGEMENT_DETAIL, id });
  const [waves, setWaves] = useState<WaveWorker[]>(DEMO_WAVES);
  const [reasoning, setReasoning] = useState<ReasoningEvent[]>(DEMO_REASONING_STREAM);
  const [graph, setGraph] = useState<SurfaceGraphData>(DEMO_GRAPH);
  const [matrix, setMatrix] = useState<AuthMatrixRow[]>(DEMO_MATRIX);
  const [traffic, setTraffic] = useState<TrafficRecord[]>(DEMO_TRAFFIC);
  const [jsFiles, setJsFiles] = useState<OxBurpJsEntry[]>(DEMO_OXBURP_JS);
  const [sessions, setSessions] = useState<ActorSessionHealth[]>(DEMO_SESSIONS);

  const [activeTab, setActiveTab] = useState<MissionTab>("graph");
  const [objectiveStage, setObjectiveStage] = useState<StageRole>("wave_hunter");
  const [objectiveInput, setObjectiveInput] = useState("");
  const [notice, setNotice] = useState<string | null>(null);
  const [killModalOpen, setKillModalOpen] = useState(false);

  useEffect(() => {
    let active = true;
    fetchEngagementBundle(id).then((res) => {
      if (!active) return;
      setApiLive(res.live);
      setDetail(res.data.detail);
      setWaves(res.data.waves);
      setReasoning(res.data.reasoning);
      setGraph(res.data.graph);
      setMatrix(res.data.matrix);
      setTraffic(res.data.traffic);
      setJsFiles(res.data.oxburpJs);
      setSessions(res.data.sessions);
    });

    const disconnect = createEngagementWebSocket(
      id,
      (payload) => {
        const evType = String(payload.type || "");
        const body = (payload.payload as Record<string, unknown> | undefined) || payload;
        const msg =
          typeof body.message === "string"
            ? body.message
            : typeof body.objective === "string"
            ? body.objective
            : typeof body.state === "string"
            ? `${evType}: ${body.state}`
            : "";

        if (msg) {
          const nextEv: ReasoningEvent = {
            id: `ws-${Date.now()}`,
            timestamp: new Date().toLocaleTimeString(),
            agent: String(body.agent || body.worker_name || evType || "orchestrator"),
            stage: (body.stage_role as StageRole) || "coordinator",
            kind:
              evType === "objective_injected"
                ? "objective"
                : evType === "finding_verified"
                ? "finding"
                : "thought",
            tool_name: evType || undefined,
            message: msg,
            status: evType === "finding_verified" ? "verified" : "ok",
          };
          setReasoning((prev) => [nextEv, ...prev].slice(0, 60));
        }
      },
      (connected) => setWsLive(connected)
    );

    return () => {
      active = false;
      disconnect();
    };
  }, [id]);

  const handleStepSwitch = async (nextStep: 1 | 2) => {
    await switchEngagementStep(id, nextStep);
    setDetail((prev) => ({
      ...prev,
      active_step: nextStep,
      state: nextStep === 1 ? "STEP1_WAVE_HUNT" : "STEP2_REPLAY_VERIFY",
    }));
    setNotice(
      t("mission.stepSwitchNotice", {
        step: nextStep === 1 ? t("mission.telemetryStep1") : t("mission.telemetryStep2"),
      })
    );
  };

  const handlePauseResume = async () => {
    const isPaused = detail.state === "PAUSED";
    await controlEngagementAction(id, isPaused ? "resume" : "pause");
    setDetail((prev) => ({
      ...prev,
      state: isPaused
        ? prev.active_step === 1
          ? "STEP1_WAVE_HUNT"
          : "STEP2_REPLAY_VERIFY"
        : "PAUSED",
    }));
  };

  const handleConfirmKill = async () => {
    await controlEngagementAction(id, "kill");
    setDetail((prev) => ({ ...prev, state: "KILLED", live_rps: 0, active_waves: 0 }));
    setWaves((prev) => prev.map((w) => ({ ...w, status: "KILLED" })));
    setKillModalOpen(false);
  };

  const handleInjectObjective = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!objectiveInput.trim()) return;
    const text = objectiveInput.trim();
    await injectLiveObjective(id, objectiveStage, text);
    const ev: ReasoningEvent = {
      id: `obj-${Date.now()}`,
      timestamp: new Date().toLocaleTimeString(),
      agent: "operator",
      stage: objectiveStage,
      kind: "objective",
      tool_name: "live_objective_injector",
      message: text,
      status: "ok",
    };
    setReasoning((prev) => [ev, ...prev]);
    setObjectiveInput("");
    setNotice(t("mission.objectiveInjectedAck", { stage: tDynamic(`roles.${objectiveStage}`) }));
  };

  const isKilled = detail.state === "KILLED";
  const isPaused = detail.state === "PAUSED";

  return (
    <AppShell apiLive={apiLive} activeEngagementId={id}>
      <div className="space-y-5">
        {/* Persistent Top Telemetry Bar */}
        <div className="p-4 rounded-xl tactical-card border-obsidian-borderStrong space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2.5">
                <h1 className="font-display text-xl sm:text-2xl font-bold text-white">
                  {detail.name}
                </h1>
                <PhaseBadge state={detail.state} />
              </div>
              <div className="font-mono text-xs text-slate-400">
                {detail.target_root} · {detail.slug}
              </div>
            </div>

            {/* Control Buttons + Kill Switch */}
            <div className="flex flex-wrap items-center gap-2.5">
              <Link
                href={`/engagements/${id}/findings`}
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-tactical-emerald/15 hover:bg-tactical-emerald/25 border border-tactical-emerald/40 text-xs font-mono font-semibold text-tactical-emerald transition-colors"
              >
                <ShieldCheck className="h-3.5 w-3.5" />
                <span>{t("mission.viewFindingsLink", { count: detail.verified_findings })}</span>
              </Link>

              <button
                type="button"
                disabled={isKilled}
                onClick={handlePauseResume}
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-obsidian-elevated hover:bg-obsidian-border border border-obsidian-borderStrong text-xs font-semibold text-slate-100 disabled:opacity-40"
              >
                {isPaused ? (
                  <>
                    <Play className="h-3.5 w-3.5 text-tactical-emerald" />
                    <span>{t("mission.resumeHunt")}</span>
                  </>
                ) : (
                  <>
                    <Pause className="h-3.5 w-3.5 text-tactical-amber" />
                    <span>{t("mission.pauseHunt")}</span>
                  </>
                )}
              </button>

              <button
                type="button"
                disabled={isKilled}
                onClick={() => setKillModalOpen(true)}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-tactical-crimson hover:bg-rose-500 text-white font-mono text-xs font-bold tracking-wider shadow-crimsonGlow disabled:opacity-40 transition-colors"
              >
                <AlertOctagon className="h-4 w-4" />
                <span>{t("mission.killSwitch")}</span>
              </button>
            </div>
          </div>

          {/* Telemetry Metrics Strip */}
          <div className="grid grid-cols-1 md:grid-cols-12 gap-3 pt-3 border-t border-obsidian-border items-center">
            {/* Step 1 / Step 2 Mode Switcher */}
            <div className="md:col-span-4 grid grid-cols-2 p-1 rounded-lg bg-obsidian-root border border-obsidian-border">
              <button
                type="button"
                disabled={isKilled}
                onClick={() => handleStepSwitch(1)}
                className={cn(
                  "py-2 px-2 rounded-md text-[11px] font-mono font-semibold transition-colors",
                  detail.active_step === 1
                    ? "bg-tactical-cyan/20 text-tactical-cyan border border-tactical-cyan/45"
                    : "text-slate-400 hover:text-slate-200"
                )}
              >
                {t("mission.telemetryStep1")}
              </button>
              <button
                type="button"
                disabled={isKilled}
                onClick={() => handleStepSwitch(2)}
                className={cn(
                  "py-2 px-2 rounded-md text-[11px] font-mono font-semibold transition-colors",
                  detail.active_step === 2
                    ? "bg-tactical-indigo/25 text-indigo-200 border border-tactical-indigo/50"
                    : "text-slate-400 hover:text-slate-200"
                )}
              >
                {t("mission.telemetryStep2")}
              </button>
            </div>

            {/* VerumX8 Coverage Triple */}
            <div className="md:col-span-4 px-3.5 py-2 rounded-lg bg-obsidian-root border border-obsidian-border flex items-center justify-between gap-2">
              <span className="text-[11px] font-mono uppercase text-slate-500">
                {t("mission.coverageLabel")}
              </span>
              <div className="flex items-center gap-2 text-xs font-mono">
                <span className="text-tactical-cyan">
                  {t("mission.coverageMapped")}: {detail.coverage.mapped}
                </span>
                <span className="text-slate-600">/</span>
                <span className="text-tactical-emerald">
                  {t("mission.coverageDeep")}: {detail.coverage.deep}
                </span>
                <span className="text-slate-600">/</span>
                <span className="text-tactical-amber">
                  {t("mission.coverageUnknown")}: {detail.coverage.unknown}
                </span>
              </div>
            </div>

            {/* Live RPS + Token/$ Meter */}
            <div className="md:col-span-4 grid grid-cols-2 gap-2.5">
              <div className="px-3 py-2 rounded-lg bg-obsidian-root border border-obsidian-border flex items-center justify-between text-xs font-mono">
                <span className="text-slate-500">{t("mission.liveRpsLabel")}</span>
                <span className="text-tactical-cyan font-semibold">
                  {detail.live_rps}/{detail.max_rps} {t("common.rpsUnit")}
                </span>
              </div>
              <div className="px-3 py-2 rounded-lg bg-obsidian-root border border-obsidian-border flex items-center justify-between text-xs font-mono">
                <span className="text-slate-500">{t("mission.tokenMeterLabel")}</span>
                <span className="text-indigo-300 font-semibold">
                  {formatCurrency(detail.token_spend_usd)} ({formatCompactNumber(detail.tokens_used)})
                </span>
              </div>
            </div>
          </div>
        </div>

        {isKilled && (
          <div className="p-3.5 rounded-lg bg-tactical-crimson/15 border border-tactical-crimson/50 text-sm font-mono text-tactical-crimson flex items-center gap-2.5">
            <AlertOctagon className="h-4 w-4 shrink-0" />
            <span>{t("mission.killedBanner")}</span>
          </div>
        )}

        {notice && !isKilled && (
          <div className="px-4 py-2.5 rounded-lg bg-tactical-cyan/10 border border-tactical-cyan/35 text-xs font-mono text-tactical-cyan flex items-center justify-between">
            <span>{notice}</span>
            <button
              type="button"
              onClick={() => setNotice(null)}
              className="text-slate-400 hover:text-white"
            >
              ×
            </button>
          </div>
        )}

        {/* Parallel Wave Hunters + Live Reasoning Stream & Objective Injector */}
        <div className="grid xl:grid-cols-12 gap-4">
          {/* Parallel Wave Hunter Cards */}
          <div className="xl:col-span-5 space-y-3">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="font-display text-base font-semibold text-white">
                  {t("mission.waveHuntersTitle")}
                </h2>
                <p className="text-xs text-slate-400">
                  {t("mission.waveHuntersSubtitle", { active: detail.active_waves })}
                </p>
              </div>
              <Cpu className="h-4 w-4 text-tactical-cyan" />
            </div>

            {waves.map((w) => (
              <div key={w.id} className="p-4 rounded-xl tactical-card space-y-3">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="font-display text-sm font-semibold text-white">{w.name}</div>
                    <div className="font-mono text-[11px] text-tactical-cyan mt-0.5">
                      {w.target_surface}
                    </div>
                  </div>
                  <span
                    className={cn(
                      "px-2 py-0.5 rounded border text-[10px] font-mono font-semibold",
                      w.status === "KILLED"
                        ? "bg-tactical-crimson/15 text-tactical-crimson border-tactical-crimson/40"
                        : "bg-tactical-emerald/15 text-tactical-emerald border-tactical-emerald/40"
                    )}
                  >
                    {tDynamic(`status.${w.status}`)}
                  </span>
                </div>

                <p className="text-xs text-slate-400">{w.objective}</p>

                <div className="space-y-1">
                  <div className="flex justify-between text-[11px] font-mono">
                    <span className="text-slate-500">
                      {t("mission.waveModelBadge")}: {w.model}
                    </span>
                    <span className="text-slate-300">{w.progress}%</span>
                  </div>
                  <div className="h-1.5 rounded-full bg-obsidian-root overflow-hidden">
                    <div
                      className="h-full rounded-full bg-tactical-cyan"
                      style={{ width: `${w.progress}%` }}
                    />
                  </div>
                </div>
              </div>
            ))}
          </div>

          {/* Live Explainable AI Reasoning & Tool Stream + Live Objective Injector */}
          <div className="xl:col-span-7 rounded-xl tactical-card flex flex-col overflow-hidden">
            <div className="px-5 py-3.5 border-b border-obsidian-border flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Terminal className="h-4 w-4 text-tactical-cyan" />
                <div>
                  <h2 className="font-display text-base font-semibold text-white">
                    {t("mission.reasoningStreamTitle")}
                  </h2>
                  <p className="text-xs text-slate-400">{t("mission.reasoningStreamSubtitle")}</p>
                </div>
              </div>

              <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded bg-obsidian-root border border-obsidian-border text-[10px] font-mono text-tactical-cyan">
                <Radio className="h-3 w-3 animate-pulse" />
                <span>{wsLive ? t("mission.streamLive") : t("mission.streamSimulated")}</span>
              </span>
            </div>

            <div className="flex-1 p-4 space-y-2.5 max-h-[340px] overflow-y-auto font-mono text-xs bg-[#080B12]">
              {reasoning.map((ev) => (
                <div
                  key={ev.id}
                  className={cn(
                    "p-3 rounded-lg border",
                    ev.status === "blocked"
                      ? "bg-tactical-violet/10 border-tactical-violet/45"
                      : ev.status === "verified"
                      ? "bg-tactical-emerald/10 border-tactical-emerald/40"
                      : ev.kind === "objective"
                      ? "bg-tactical-cyan/10 border-tactical-cyan/45"
                      : "bg-obsidian-card border-obsidian-border"
                  )}
                >
                  <div className="flex flex-wrap items-center gap-2 text-[11px] mb-1">
                    <span className="text-slate-500">{ev.timestamp}</span>
                    <span className="px-1.5 py-0.5 rounded bg-obsidian-root text-tactical-cyan">
                      {ev.agent}
                    </span>
                    {ev.tool_name && (
                      <span className="px-1.5 py-0.5 rounded bg-obsidian-elevated text-indigo-300">
                        {ev.tool_name}
                      </span>
                    )}
                    {ev.status === "blocked" && (
                      <ShieldAlert className="h-3.5 w-3.5 text-tactical-violet" />
                    )}
                  </div>
                  <div className="text-slate-200 leading-relaxed">{ev.message}</div>
                </div>
              ))}
            </div>

            {/* Live Objective Injector */}
            <form
              onSubmit={handleInjectObjective}
              className="p-3.5 border-t border-obsidian-border bg-obsidian-card space-y-2"
            >
              <div className="text-[11px] font-mono uppercase tracking-wider text-tactical-cyan">
                {t("mission.objectiveInjectorTitle")}
              </div>
              <div className="flex flex-col sm:flex-row gap-2">
                <select
                  value={objectiveStage}
                  onChange={(e) => setObjectiveStage(e.target.value as StageRole)}
                  aria-label={t("mission.objectiveInjectorStage")}
                  className="px-2.5 py-2 rounded-lg bg-obsidian-root border border-obsidian-border font-mono text-xs text-slate-200"
                >
                  {STAGE_ROLES_ORDER.map((r) => (
                    <option key={r} value={r}>
                      {tDynamic(`roles.${r}`)}
                    </option>
                  ))}
                </select>
                <input
                  value={objectiveInput}
                  onChange={(e) => setObjectiveInput(e.target.value)}
                  placeholder={t("mission.objectiveInjectorPlaceholder")}
                  disabled={isKilled}
                  className="flex-1 px-3 py-2 rounded-lg bg-obsidian-root border border-obsidian-border font-mono text-xs text-white placeholder:text-slate-600 focus:border-tactical-cyan focus:outline-none"
                />
                <button
                  type="submit"
                  disabled={isKilled || !objectiveInput.trim()}
                  className="inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-lg bg-tactical-cyan hover:bg-cyan-400 text-obsidian-root font-semibold text-xs disabled:opacity-45"
                >
                  <Send className="h-3.5 w-3.5" />
                  <span>{t("mission.objectiveInjectorSend")}</span>
                </button>
              </div>
            </form>
          </div>
        </div>

        {/* Interactive Sub-Tabs */}
        <div className="space-y-4">
          <div className="flex flex-wrap gap-2 border-b border-obsidian-border pb-3">
            {(
              [
                ["graph", t("mission.tabGraph"), GitBranch],
                ["matrix", t("mission.tabMatrix"), Grid3X3],
                ["traffic", t("mission.tabTraffic"), Activity],
                ["sessions", t("mission.tabSessions"), Users],
              ] as const
            ).map(([tabKey, label, Icon]) => (
              <button
                key={tabKey}
                type="button"
                onClick={() => setActiveTab(tabKey)}
                className={cn(
                  "inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold border transition-colors",
                  activeTab === tabKey
                    ? "bg-tactical-cyan/15 text-white border-tactical-cyan/50"
                    : "bg-obsidian-card text-slate-400 border-obsidian-border hover:text-slate-200"
                )}
              >
                <Icon
                  className={cn(
                    "h-3.5 w-3.5",
                    activeTab === tabKey ? "text-tactical-cyan" : "text-slate-500"
                  )}
                />
                <span>{label}</span>
              </button>
            ))}
          </div>

          {activeTab === "graph" && <AttackSurfaceGraph graph={graph} />}
          {activeTab === "matrix" && <CoverageAuthMatrix rows={matrix} />}
          {activeTab === "traffic" && <TrafficOxBurpFeed traffic={traffic} jsFiles={jsFiles} />}
          {activeTab === "sessions" && <DualActorHealth sessions={sessions} />}
        </div>
      </div>

      {/* Emergency Kill-Switch Confirmation Modal */}
      {killModalOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-sm p-4"
          onClick={() => setKillModalOpen(false)}
        >
          <div
            className="w-full max-w-md p-6 rounded-xl tactical-elevated border-tactical-crimson/60 space-y-4"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center gap-2.5 text-tactical-crimson">
              <AlertOctagon className="h-5 w-5" />
              <h3 className="font-display text-lg font-bold">{t("mission.killModalTitle")}</h3>
            </div>
            <p className="text-sm text-slate-300 leading-relaxed">{t("mission.killModalDesc")}</p>
            <div className="flex items-center justify-end gap-2.5 pt-2">
              <button
                type="button"
                onClick={() => setKillModalOpen(false)}
                className="px-4 py-2 rounded-lg bg-obsidian-card border border-obsidian-border text-xs font-medium text-slate-300"
              >
                {t("common.cancel")}
              </button>
              <button
                type="button"
                onClick={handleConfirmKill}
                className="px-4 py-2 rounded-lg bg-tactical-crimson hover:bg-rose-500 text-white font-mono text-xs font-bold shadow-crimsonGlow"
              >
                {t("mission.killModalConfirm")}
              </button>
            </div>
          </div>
        </div>
      )}
    </AppShell>
  );
}
