"use client";

import React, { use, useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  Activity,
  AlertOctagon,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  GitBranch,
  Globe,
  Grid3X3,
  Loader2,
  Pause,
  Play,
  Radio,
  RotateCcw,
  Send,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
  Users,
} from "lucide-react";
import { AppShell } from "@/components/AppShell";
import { LiveBrowserPanel } from "@/components/LiveBrowserPanel";
import { MarkdownMessage } from "@/components/MarkdownMessage";
import { PhaseBadge } from "@/components/StatusBadges";
import { AttackSurfaceGraph } from "@/components/mission/AttackSurfaceGraph";
import { CoverageAuthMatrix } from "@/components/mission/CoverageAuthMatrix";
import { TrafficOxBurpFeed } from "@/components/mission/TrafficOxBurpFeed";
import { DualActorHealth } from "@/components/mission/DualActorHealth";
import { useI18n } from "@/lib/i18n";
import {
  ApiError,
  type BrowserFrame,
  controlEngagementAction,
  createEngagementWebSocket,
  deleteEngagement,
  fetchEngagementBundle,
  getBrowserFrames,
  injectLiveObjective,
  parseReasoningEvent,
  rerunEngagement,
  setStoredActiveEngagementId,
  switchEngagementStep,
} from "@/lib/api";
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
type RightPanelView = "split" | "browser" | "reasoning";

export default function LiveMissionControlPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = use(params);
  const router = useRouter();
  const { t, tDynamic } = useI18n();

  const [loading, setLoading] = useState(true);
  const [apiError, setApiError] = useState<string | null>(null);
  const [wsLive, setWsLive] = useState(false);

  const [detail, setDetail] = useState<EngagementDetail | null>(null);
  const [waves, setWaves] = useState<WaveWorker[]>([]);
  const [reasoning, setReasoning] = useState<ReasoningEvent[]>([]);
  const [graph, setGraph] = useState<SurfaceGraphData>({ nodes: [], edges: [] });
  const [matrix, setMatrix] = useState<AuthMatrixRow[]>([]);
  const [traffic, setTraffic] = useState<TrafficRecord[]>([]);
  const [jsFiles, setJsFiles] = useState<OxBurpJsEntry[]>([]);
  const [sessions, setSessions] = useState<ActorSessionHealth[]>([]);

  const [activeTab, setActiveTab] = useState<MissionTab>("graph");
  const [rightView, setRightView] = useState<RightPanelView>("split");
  const [browserFrames, setBrowserFrames] = useState<BrowserFrame[]>([]);
  const [objectiveStage, setObjectiveStage] = useState<StageRole>("wave_hunter");
  const [objectiveInput, setObjectiveInput] = useState("");
  const [notice, setNotice] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [killModalOpen, setKillModalOpen] = useState(false);
  const [expandedRawIds, setExpandedRawIds] = useState<Record<string, boolean>>({});
  const [lastStopReason, setLastStopReason] = useState<string | null>(null);
  const [rerunning, setRerunning] = useState(false);

  const loadMission = useCallback(
    async (silent = false) => {
      if (!silent) setLoading(true);
      setApiError(null);
      try {
        const bundle = await fetchEngagementBundle(id);
        setDetail(bundle.detail);
        setWaves(bundle.waves);
        setReasoning(bundle.reasoning);
        setGraph(bundle.graph);
        setMatrix(bundle.matrix);
        setTraffic(bundle.traffic);
        setJsFiles(bundle.oxburpJs);
        setSessions(bundle.sessions);
        getBrowserFrames(id)
          .then((frames) => setBrowserFrames(frames))
          .catch(() => undefined);
        if (bundle.detail.latest_run_error) {
          setLastStopReason(bundle.detail.latest_run_error);
        }
      } catch (err) {
        if (!silent) {
          if (err instanceof ApiError) {
            setApiError(
              err.unreachable
                ? t("common.apiUnreachable", { url: err.detail })
                : err.detail
            );
          } else {
            setApiError(t("auth.errorApiUnreachable"));
          }
          setDetail(null);
        }
      } finally {
        if (!silent) setLoading(false);
      }
    },
    [id, t]
  );

  useEffect(() => {
    void loadMission(false);

    const poll = setInterval(() => {
      void loadMission(true);
    }, 4000);

    const disconnect = createEngagementWebSocket(
      id,
      (payload) => {
        const evType = String(payload.type || "");
        const body = (payload.payload as Record<string, unknown> | undefined) || payload;
        if (evType === "browser_frame" && body && typeof body.frame_id === "string") {
          const frame = body as unknown as BrowserFrame;
          setBrowserFrames((prev) => {
            if (prev.some((f) => f.frame_id === frame.frame_id)) return prev;
            return [frame, ...prev].slice(0, 30);
          });
          return;
        }
        const parsedEv = parseReasoningEvent(payload);
        if (parsedEv.message) {
          setReasoning((prev) => {
            if (prev.some((p) => p.id === parsedEv.id)) return prev;
            return [parsedEv, ...prev].slice(0, 120);
          });
        }

        if (evType === "coverage_update" && body) {
          setDetail((prev) =>
            prev
              ? {
                  ...prev,
                  coverage: {
                    mapped: Number(body.mapped ?? prev.coverage.mapped),
                    deep: Number(body.deep ?? prev.coverage.deep),
                    unknown: Number(body.unknown ?? prev.coverage.unknown),
                  },
                }
              : prev
          );
        }
        if (evType === "state_transition" && typeof body.to === "string") {
          setDetail((prev) =>
            prev ? { ...prev, state: body.to as EngagementDetail["state"] } : prev
          );
          if (typeof body.error === "string" && body.error.trim()) {
            setLastStopReason(body.error.trim());
          } else if (typeof body.reason === "string" && body.reason.trim()) {
            setLastStopReason(body.reason.trim());
          }
        }
        if (evType === "kill_switch" && typeof body.reason === "string") {
          setLastStopReason(body.reason);
        }
      },
      (connected) => setWsLive(connected)
    );

    return () => {
      clearInterval(poll);
      disconnect();
    };
  }, [id, loadMission]);

  const handleStepSwitch = async (nextStep: 1 | 2) => {
    setActionError(null);
    try {
      await switchEngagementStep(id, nextStep);
      setDetail((prev) =>
        prev
          ? {
              ...prev,
              active_step: nextStep,
              state: nextStep === 1 ? "STEP1_WAVE_HUNT" : "STEP2_REPLAY_VERIFY",
            }
          : prev
      );
      setNotice(
        t("mission.stepSwitchNotice", {
          step: nextStep === 1 ? t("mission.telemetryStep1") : t("mission.telemetryStep2"),
        })
      );
    } catch (err) {
      const detailMsg = err instanceof ApiError ? err.detail : t("auth.errorApiUnreachable");
      setActionError(t("common.requestFailed", { detail: detailMsg }));
    }
  };

  const handlePauseResume = async () => {
    if (!detail) return;
    setActionError(null);
    const isPaused = detail.state === "PAUSED";
    try {
      await controlEngagementAction(id, isPaused ? "resume" : "pause");
      setDetail((prev) =>
        prev
          ? {
              ...prev,
              state: isPaused
                ? prev.active_step === 1
                  ? "STEP1_WAVE_HUNT"
                  : "STEP2_REPLAY_VERIFY"
                : "PAUSED",
            }
          : prev
      );
    } catch (err) {
      const detailMsg = err instanceof ApiError ? err.detail : t("auth.errorApiUnreachable");
      setActionError(t("common.requestFailed", { detail: detailMsg }));
    }
  };

  const handleRerun = async () => {
    if (!detail || rerunning) return;
    setRerunning(true);
    setActionError(null);
    setLastStopReason(null);
    try {
      const res = await rerunEngagement(id);
      if (res.engagement_id && res.engagement_id !== id) {
        setStoredActiveEngagementId(res.engagement_id);
        router.push(`/engagements/${res.engagement_id}`);
        return;
      }
      setDetail((prev) =>
        prev ? { ...prev, state: res.state, latest_run_error: undefined } : prev
      );
      setNotice(
        t("mission.rerunNotice", { phase: tDynamic(`status.${res.resumed_from}`) })
      );
      void loadMission(true);
    } catch (err) {
      const detailMsg = err instanceof ApiError ? err.detail : t("auth.errorApiUnreachable");
      setActionError(t("common.requestFailed", { detail: detailMsg }));
    } finally {
      setRerunning(false);
    }
  };

  const handleDeleteCurrent = async () => {
    if (
      typeof window !== "undefined" &&
      !window.confirm(t("mission.deleteEngagementConfirm"))
    ) {
      return;
    }
    setActionError(null);
    try {
      await deleteEngagement(id);
      router.replace("/");
    } catch (err) {
      const detailMsg = err instanceof ApiError ? err.detail : t("auth.errorApiUnreachable");
      setActionError(t("common.requestFailed", { detail: detailMsg }));
    }
  };

  const handleConfirmKill = async () => {
    setActionError(null);
    try {
      await controlEngagementAction(id, "kill");
      setDetail((prev) => (prev ? { ...prev, state: "KILLED", live_rps: 0, active_waves: 0 } : prev));
      setWaves((prev) => prev.map((w) => ({ ...w, status: "KILLED" })));
      setKillModalOpen(false);
    } catch (err) {
      const detailMsg = err instanceof ApiError ? err.detail : t("auth.errorApiUnreachable");
      setActionError(t("common.requestFailed", { detail: detailMsg }));
      setKillModalOpen(false);
    }
  };

  const handleInjectObjective = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!objectiveInput.trim()) return;
    setActionError(null);
    const text = objectiveInput.trim();
    try {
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
    } catch (err) {
      const detailMsg = err instanceof ApiError ? err.detail : t("auth.errorApiUnreachable");
      setActionError(t("common.requestFailed", { detail: detailMsg }));
    }
  };

  if (loading && !detail) {
    return (
      <AppShell apiError={apiError} onRetry={loadMission} activeEngagementId={id}>
        <div className="p-12 rounded-xl tactical-card text-center font-mono text-xs text-slate-400">
          {t("app.loading")}
        </div>
      </AppShell>
    );
  }

  if (!detail) {
    return (
      <AppShell apiError={apiError} onRetry={loadMission}>
        <div className="p-12 rounded-xl tactical-card text-center space-y-3">
          <div className="font-display text-xl font-bold text-white">
            {t("mission.notFoundTitle")}
          </div>
          <p className="text-sm text-slate-400">{t("mission.notFoundDesc")}</p>
          <Link
            href="/"
            className="inline-flex items-center px-4 py-2 rounded-lg bg-tactical-cyan/15 border border-tactical-cyan/40 text-xs font-mono text-tactical-cyan"
          >
            {t("mission.returnCommandCenter")}
          </Link>
        </div>
      </AppShell>
    );
  }

  const isKilled = detail.state === "KILLED";
  const isPaused = detail.state === "PAUSED";

  return (
    <AppShell apiError={apiError} onRetry={loadMission} activeEngagementId={id}>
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

              {(detail.state === "FAILED" ||
                detail.state === "KILLED" ||
                detail.state === "COMPLETED") && (
                <button
                  type="button"
                  disabled={rerunning}
                  onClick={handleRerun}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-tactical-cyan hover:bg-cyan-400 text-obsidian-root font-mono text-xs font-bold shadow-cyanGlow disabled:opacity-50 transition-colors"
                >
                  <RotateCcw className={cn("h-3.5 w-3.5", rerunning && "animate-spin")} />
                  <span>{rerunning ? t("mission.rerunningHunt") : t("mission.rerunHunt")}</span>
                </button>
              )}

              <button
                type="button"
                disabled={isKilled || detail.state === "FAILED" || detail.state === "COMPLETED"}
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

              <button
                type="button"
                onClick={handleDeleteCurrent}
                title={t("mission.deleteEngagement")}
                aria-label={t("mission.deleteEngagement")}
                className="inline-flex items-center gap-1.5 px-2.5 py-2 rounded-lg bg-obsidian-root hover:bg-tactical-crimson/15 border border-obsidian-border text-slate-400 hover:text-tactical-crimson text-xs transition-colors"
              >
                <Trash2 className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>

          {/* Telemetry Metrics Strip */}
          <div className="grid grid-cols-1 md:grid-cols-12 gap-3 pt-3 border-t border-obsidian-border items-center">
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

        {actionError && (
          <div className="px-4 py-2.5 rounded-lg bg-tactical-crimson/12 border border-tactical-crimson/40 text-xs font-mono text-tactical-crimson flex items-center justify-between">
            <span>{actionError}</span>
            <button
              type="button"
              onClick={() => setActionError(null)}
              className="text-slate-400 hover:text-white"
            >
              ×
            </button>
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

            {waves.length === 0 ? (
              <div className="p-8 rounded-xl tactical-card text-center text-xs font-mono text-slate-500">
                {t("mission.waveHuntersEmpty")}
              </div>
            ) : (
              <div className="max-h-[620px] overflow-y-auto pr-1.5 space-y-3">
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

                  {w.objective && <p className="text-xs text-slate-400">{w.objective}</p>}

                  <div className="space-y-1">
                    <div className="flex justify-between text-[11px] font-mono">
                      <span className="text-slate-500">
                        {t("mission.waveModelBadge")}: {w.model || t("common.unknown")}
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
            )}
          </div>

          <div className="xl:col-span-7 rounded-xl tactical-card flex flex-col overflow-hidden xl:sticky xl:top-20 xl:self-start">
            <div className="px-4 py-3 border-b border-obsidian-border flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                {rightView === "browser" ? (
                  <Globe className="h-4 w-4 text-tactical-cyan" />
                ) : (
                  <Terminal className="h-4 w-4 text-tactical-cyan" />
                )}
                <div>
                  <h2 className="font-display text-sm font-semibold text-white">
                    {rightView === "browser"
                      ? t("mission.liveBrowserTitle")
                      : t("mission.reasoningStreamTitle")}
                  </h2>
                  <p className="text-[11px] text-slate-400">{t("mission.reasoningStreamSubtitle")}</p>
                </div>
              </div>

              <div className="flex items-center gap-2">
                {/* 3-way Right Panel View Switcher: Split | Live Browser | Reasoning */}
                <div className="inline-flex rounded-lg bg-obsidian-root border border-obsidian-border p-0.5 text-[10px] font-mono">
                  {(
                    [
                      ["split", t("mission.rightViewSplit")],
                      ["browser", t("mission.rightViewBrowser")],
                      ["reasoning", t("mission.rightViewReasoning")],
                    ] as const
                  ).map(([mode, label]) => (
                    <button
                      key={mode}
                      type="button"
                      onClick={() => setRightView(mode)}
                      className={cn(
                        "px-2 py-1 rounded-md transition-colors",
                        rightView === mode
                          ? "bg-tactical-cyan/20 text-tactical-cyan font-semibold"
                          : "text-slate-400 hover:text-slate-200"
                      )}
                    >
                      {label}
                    </button>
                  ))}
                </div>

                <span
                  className={cn(
                    "inline-flex items-center gap-1.5 px-2 py-0.5 rounded bg-obsidian-root border border-obsidian-border text-[10px] font-mono",
                    wsLive ? "text-tactical-emerald" : "text-slate-400"
                  )}
                >
                  <Radio className={cn("h-3 w-3", wsLive && "animate-pulse")} />
                  <span>{wsLive ? t("mission.streamLive") : t("mission.streamOffline")}</span>
                </span>
              </div>
            </div>

            {/* Live Browser Viewport (shown in Split and Live Browser views) */}
            {(rightView === "split" || rightView === "browser") && (
              <LiveBrowserPanel
                engagementId={id}
                defaultUrl={
                  detail.in_scope_domains?.[0]
                    ? detail.in_scope_domains[0].startsWith("http")
                      ? detail.in_scope_domains[0]
                      : `https://${detail.in_scope_domains[0]}`
                    : ""
                }
                frames={browserFrames}
                compact={rightView === "split"}
                onFrameCaptured={(frame) =>
                  setBrowserFrames((prev) =>
                    prev.some((f) => f.frame_id === frame.frame_id) ? prev : [frame, ...prev].slice(0, 30)
                  )
                }
              />
            )}

            {/* Live Scan Progress & Phase Stepper */}
            {(() => {
              const PIPELINE_PHASES = [
                "SCOPE_COMPILE",
                "STEP1_RECON",
                "STEP1_AUTH_MAP",
                "STEP1_WAVE_HUNT",
                "STEP2_REPLAY_VERIFY",
                "STEP2_CRITIC_GATE",
                "REPORTING",
              ] as const;
              const isRunning = (PIPELINE_PHASES as readonly string[]).includes(detail.state);
              const isCompleted = detail.state === "COMPLETED";
              const isFailed = detail.state === "FAILED";
              const activeIdx = PIPELINE_PHASES.indexOf(
                detail.state as (typeof PIPELINE_PHASES)[number]
              );
              const stopDetail = detail.latest_run_error || lastStopReason;

              return (
                <div className="px-4 py-3 border-b border-obsidian-border bg-[#0A0F1A] space-y-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
                    <div className="flex items-center gap-2">
                      {isRunning ? (
                        <Loader2 className="h-3.5 w-3.5 text-tactical-cyan animate-spin shrink-0" />
                      ) : isCompleted ? (
                        <CheckCircle2 className="h-3.5 w-3.5 text-tactical-emerald shrink-0" />
                      ) : isFailed || isKilled ? (
                        <AlertOctagon className="h-3.5 w-3.5 text-tactical-crimson shrink-0" />
                      ) : (
                        <Pause className="h-3.5 w-3.5 text-tactical-amber shrink-0" />
                      )}
                      <span
                        className={cn(
                          "font-semibold",
                          isRunning
                            ? "text-tactical-cyan"
                            : isCompleted
                            ? "text-tactical-emerald"
                            : isFailed || isKilled
                            ? "text-tactical-crimson"
                            : "text-tactical-amber"
                        )}
                      >
                        {isRunning
                          ? t("mission.scanStatusRunning")
                          : isCompleted
                          ? t("mission.scanStatusCompleted")
                          : isFailed
                          ? t("mission.scanStatusFailed")
                          : isKilled
                          ? t("mission.scanStatusKilled")
                          : t("mission.scanStatusPaused")}
                      </span>
                    </div>
                    <span className="text-slate-400">
                      {t("mission.scanCurrentPhase", {
                        phase: tDynamic(`status.${detail.state}`),
                      })}
                    </span>
                  </div>

                  {/* 7-Phase Pipeline Pills */}
                  <div className="flex flex-wrap items-center gap-1.5">
                    {PIPELINE_PHASES.map((phase, idx) => {
                      const done = isCompleted || (activeIdx > -1 && idx < activeIdx);
                      const current = activeIdx === idx;
                      return (
                        <span
                          key={phase}
                          className={cn(
                            "px-2 py-0.5 rounded text-[10px] font-mono border transition-colors",
                            current
                              ? "bg-tactical-cyan/20 text-tactical-cyan border-tactical-cyan/60 animate-pulse font-semibold"
                              : done
                              ? "bg-tactical-emerald/12 text-tactical-emerald border-tactical-emerald/35"
                              : "bg-obsidian-root text-slate-500 border-obsidian-border"
                          )}
                        >
                          {tDynamic(`status.${phase}`)}
                        </span>
                      );
                    })}
                  </div>

                  {/* Failure / Stop / Zero-Endpoint Diagnostic Banner */}
                  {(isFailed || isKilled) && stopDetail && (
                    <div className="p-2.5 rounded-lg bg-tactical-crimson/12 border border-tactical-crimson/45 text-xs font-mono text-rose-200 flex flex-wrap items-start justify-between gap-2">
                      <div className="flex items-start gap-2 flex-1 min-w-[220px]">
                        <AlertTriangle className="h-4 w-4 text-tactical-crimson shrink-0 mt-0.5" />
                        <div>
                          <div className="font-semibold text-tactical-crimson">
                            {t("mission.scanErrorReasonTitle")}
                          </div>
                          <div className="mt-0.5 break-words">{stopDetail}</div>
                        </div>
                      </div>
                      <button
                        type="button"
                        disabled={rerunning}
                        onClick={handleRerun}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-tactical-cyan hover:bg-cyan-400 text-obsidian-root font-bold text-xs shrink-0 disabled:opacity-50 transition-colors"
                      >
                        <RotateCcw className={cn("h-3.5 w-3.5", rerunning && "animate-spin")} />
                        <span>{rerunning ? t("mission.rerunningHunt") : t("mission.rerunHunt")}</span>
                      </button>
                    </div>
                  )}

                  {isPaused && (
                    <div className="p-2.5 rounded-lg bg-tactical-amber/10 border border-tactical-amber/35 text-xs font-mono text-amber-200">
                      {t("mission.scanPausedHint")}
                    </div>
                  )}

                  {isCompleted && detail.coverage.mapped === 0 && detail.verified_findings === 0 && (
                    <div className="p-2.5 rounded-lg bg-tactical-amber/10 border border-tactical-amber/35 text-xs font-mono text-amber-200 flex items-start gap-2">
                      <AlertTriangle className="h-4 w-4 text-tactical-amber shrink-0 mt-0.5" />
                      <span>{t("mission.scanZeroEndpointsHint")}</span>
                    </div>
                  )}
                </div>
              );
            })()}

            {rightView !== "browser" && (
            <div
              className={cn(
                "flex-1 p-4 space-y-3 overflow-y-auto bg-[#080B12]",
                rightView === "split" ? "max-h-[280px] min-h-[180px]" : "max-h-[480px] min-h-[240px]"
              )}
            >
              {reasoning.length === 0 ? (
                <div className="h-full flex items-center justify-center py-12 font-mono text-xs text-slate-500">
                  {t("mission.reasoningStreamEmpty")}
                </div>
              ) : (
                reasoning.map((ev) => {
                  const showRaw = Boolean(expandedRawIds[ev.id]);
                  return (
                    <div
                      key={ev.id}
                      className={cn(
                        "p-3.5 rounded-lg border space-y-2",
                        ev.status === "error"
                          ? "bg-tactical-crimson/10 border-tactical-crimson/50"
                          : ev.status === "blocked"
                          ? "bg-tactical-violet/10 border-tactical-violet/45"
                          : ev.status === "verified"
                          ? "bg-tactical-emerald/10 border-tactical-emerald/40"
                          : ev.kind === "objective"
                          ? "bg-tactical-cyan/10 border-tactical-cyan/45"
                          : ev.kind === "phase"
                          ? "bg-[#0C1220] border-obsidian-borderStrong"
                          : "bg-obsidian-card border-obsidian-border"
                      )}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="text-slate-500">{ev.timestamp}</span>
                          <span className="px-1.5 py-0.5 rounded bg-obsidian-root border border-obsidian-border text-tactical-cyan font-semibold">
                            {tDynamic(`roles.${ev.stage}`)}
                          </span>
                          {ev.tool_name && (
                            <span className="px-1.5 py-0.5 rounded bg-obsidian-elevated text-indigo-300">
                              {ev.tool_name}
                            </span>
                          )}
                          {ev.provider && ev.model && (
                            <span className="px-1.5 py-0.5 rounded bg-tactical-indigo/20 border border-tactical-indigo/40 text-indigo-200">
                              {ev.provider}/{ev.model}
                            </span>
                          )}
                          {typeof ev.tokens === "number" && ev.tokens > 0 && (
                            <span className="text-slate-400">
                              {formatCompactNumber(ev.tokens)} {t("common.tokensUnit")}
                              {typeof ev.cost_usd === "number" && ev.cost_usd > 0
                                ? ` · ${formatCurrency(ev.cost_usd)}`
                                : ""}
                            </span>
                          )}
                          {typeof ev.exit_code === "number" && (
                            <span
                              className={cn(
                                "px-1.5 py-0.5 rounded border",
                                ev.exit_code === 0
                                  ? "bg-tactical-emerald/12 border-tactical-emerald/35 text-tactical-emerald"
                                  : "bg-tactical-crimson/15 border-tactical-crimson/40 text-tactical-crimson"
                              )}
                            >
                              {t("mission.eventExitCode", { code: ev.exit_code })}
                            </span>
                          )}
                          {ev.status === "blocked" && (
                            <ShieldAlert className="h-3.5 w-3.5 text-tactical-violet" />
                          )}
                        </div>

                        {ev.raw_json && (
                          <button
                            type="button"
                            onClick={() =>
                              setExpandedRawIds((prev) => ({ ...prev, [ev.id]: !prev[ev.id] }))
                            }
                            className="px-1.5 py-0.5 rounded bg-obsidian-root hover:bg-obsidian-elevated border border-obsidian-border text-[10px] text-slate-400 hover:text-slate-200 transition-colors"
                          >
                            {t("mission.eventRawToggle")}
                          </button>
                        )}
                      </div>

                      {ev.command && (
                        <div className="px-2.5 py-1.5 rounded bg-obsidian-root border border-obsidian-border font-mono text-[11px] text-cyan-200 overflow-x-auto">
                          $ {ev.command}
                        </div>
                      )}

                      {showRaw && ev.raw_json ? (
                        <pre className="p-2.5 rounded bg-obsidian-root border border-obsidian-border font-mono text-[11px] text-slate-300 overflow-x-auto max-h-60">
                          {ev.raw_json}
                        </pre>
                      ) : (
                        <MarkdownMessage content={ev.message} />
                      )}
                    </div>
                  );
                })
              )}
            </div>
            )}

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

          {activeTab === "graph" && <AttackSurfaceGraph graph={graph} onRefresh={loadMission} />}
          {activeTab === "matrix" && <CoverageAuthMatrix rows={matrix} />}
          {activeTab === "traffic" && <TrafficOxBurpFeed traffic={traffic} jsFiles={jsFiles} />}
          {activeTab === "sessions" && (
            <DualActorHealth sessions={sessions} onRefresh={loadMission} />
          )}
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
