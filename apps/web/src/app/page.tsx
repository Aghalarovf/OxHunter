"use client";

import React, { useCallback, useEffect, useRef, useState } from "react";
import Link from "next/link";
import {
  Activity,
  ArrowUpRight,
  Bot,
  Cpu,
  FileJson2,
  GripHorizontal,
  MessageSquare,
  Minus,
  Plus,
  RefreshCw,
  Send,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
  User as UserIcon,
  Zap,
} from "lucide-react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { AppShell } from "@/components/AppShell";
import { MarkdownMessage } from "@/components/MarkdownMessage";
import { PhaseBadge } from "@/components/StatusBadges";
import { useI18n } from "@/lib/i18n";
import {
  ApiError,
  createOrchestratorThread,
  deleteEngagement,
  deleteOrchestratorThread,
  fetchDashboardSummary,
  fetchOrchestratorThread,
  setStoredActiveEngagementId,
  streamOrchestratorChat,
} from "@/lib/api";
import { STAGE_ROLES_ORDER } from "@/lib/models-catalog";
import type { DashboardSummary, OrchestratorChatMessage, SeverityLevel, StageRole } from "@/lib/types";
import { cn, formatCompactNumber, formatCurrency } from "@/lib/utils";

const SEVERITY_COLORS: Record<SeverityLevel, string> = {
  CRITICAL: "#F43F5E",
  HIGH: "#F59E0B",
  MEDIUM: "#EAB308",
  LOW: "#06B6D4",
  INFO: "#64748B",
};

const EMPTY_DASHBOARD: DashboardSummary = {
  source_file: "command_center.json",
  active_hunts: 0,
  running_waves: 0,
  verified_findings: 0,
  critical_findings: 0,
  high_findings: 0,
  blocked_guardrail_events: 0,
  total_token_spend_usd: 0,
  total_tokens_used: 0,
  severity_breakdown: [
    { severity: "CRITICAL", count: 0 },
    { severity: "HIGH", count: 0 },
    { severity: "MEDIUM", count: 0 },
    { severity: "LOW", count: 0 },
  ],
  telemetry_series: [],
  engagements: [],
  recent_guardrail_events: [],
  active_thread_id: null,
  orchestrator_threads: [],
  orchestrator_messages: [],
};

export default function CommandCenterPage() {
  const { t, tDynamic } = useI18n();
  const [data, setData] = useState<DashboardSummary>(EMPTY_DASHBOARD);
  const [loading, setLoading] = useState(true);
  const [syncing, setSyncing] = useState(false);
  const [apiError, setApiError] = useState<string | null>(null);

  // Orchestrator Command & AI Steering state
  const [activeThreadId, setActiveThreadId] = useState<string | null>(null);
  const [threadMessages, setThreadMessages] = useState<OrchestratorChatMessage[]>([]);
  const [loadingThread, setLoadingThread] = useState(false);
  const [chatTargetId, setChatTargetId] = useState<string>("");
  const [chatStage, setChatStage] = useState<StageRole>("coordinator");
  const [injectDirective, setInjectDirective] = useState(true);
  const [chatInput, setChatInput] = useState("");
  const [sendingChat, setSendingChat] = useState(false);
  const [chatNotice, setChatNotice] = useState<string | null>(null);
  const [chatError, setChatError] = useState<string | null>(null);
  const [chatHeight, setChatHeight] = useState<number>(240);
  const [streamingDraft, setStreamingDraft] = useState<{
    text: string;
    provider?: string | null;
    model_name?: string | null;
    stage_role: StageRole;
  } | null>(null);
  const draggingRef = useRef<{ startY: number; startHeight: number } | null>(null);
  const activeThreadIdRef = useRef<string | null>(null);
  const sendingChatRef = useRef<boolean>(false);
  const chatScrollRef = useRef<HTMLDivElement | null>(null);
  const chatTextareaRef = useRef<HTMLTextAreaElement | null>(null);
  const stickToBottomRef = useRef<boolean>(true);

  useEffect(() => {
    activeThreadIdRef.current = activeThreadId;
  }, [activeThreadId]);

  useEffect(() => {
    sendingChatRef.current = sendingChat;
  }, [sendingChat]);

  const scrollChatToBottom = useCallback((force = false) => {
    const el = chatScrollRef.current;
    if (!el) return;
    if (force || stickToBottomRef.current) {
      el.scrollTop = el.scrollHeight;
    }
  }, []);

  useEffect(() => {
    scrollChatToBottom(false);
  }, [threadMessages, streamingDraft, scrollChatToBottom]);

  const handleChatScroll = () => {
    const el = chatScrollRef.current;
    if (!el) return;
    const distanceFromBottom = el.scrollHeight - el.scrollTop - el.clientHeight;
    stickToBottomRef.current = distanceFromBottom < 80;
  };

  const selectThread = useCallback(async (threadId: string) => {
    setLoadingThread(true);
    setChatError(null);
    try {
      const detail = await fetchOrchestratorThread(threadId);
      setActiveThreadId(detail.id);
      setThreadMessages(detail.messages || []);
      if (detail.engagement_id !== undefined) {
        setChatTargetId(detail.engagement_id || "");
      }
      if (detail.stage_role) {
        setChatStage(detail.stage_role);
      }
      try {
        window.localStorage.setItem("oxhunter_active_chat_thread_id", detail.id);
      } catch {
        // Ignore storage write errors
      }
    } catch (err) {
      const detail = err instanceof ApiError ? err.detail : t("auth.errorApiUnreachable");
      setChatError(t("common.requestFailed", { detail }));
    } finally {
      setLoadingThread(false);
    }
  }, [t]);

  const handleNewThread = async () => {
    setChatError(null);
    setChatNotice(null);
    try {
      const created = await createOrchestratorThread({
        engagement_id: chatTargetId || null,
        stage_role: chatStage,
      });
      setActiveThreadId(created.id);
      setThreadMessages([]);
      try {
        window.localStorage.setItem("oxhunter_active_chat_thread_id", created.id);
      } catch {
        // Ignore storage write errors
      }
      void loadSummary(true);
    } catch (err) {
      const detail = err instanceof ApiError ? err.detail : t("auth.errorApiUnreachable");
      setChatError(t("common.requestFailed", { detail }));
    }
  };

  const handleDeleteThread = async (threadId: string, e: React.MouseEvent) => {
    e.stopPropagation();
    setChatError(null);
    try {
      await deleteOrchestratorThread(threadId);
      if (activeThreadIdRef.current === threadId) {
        setActiveThreadId(null);
        setThreadMessages([]);
        try {
          window.localStorage.removeItem("oxhunter_active_chat_thread_id");
        } catch {
          // Ignore storage errors
        }
      }
      void loadSummary(true);
    } catch (err) {
      const detail = err instanceof ApiError ? err.detail : t("auth.errorApiUnreachable");
      setChatError(t("common.requestFailed", { detail }));
    }
  };

  useEffect(() => {
    try {
      const saved = Number(window.localStorage.getItem("oxhunter_orch_chat_height"));
      if (Number.isFinite(saved) && saved >= 140 && saved <= 760) {
        setChatHeight(saved);
      }
    } catch {
      // Ignore storage read errors
    }
  }, []);

  const updateChatHeight = useCallback((next: number) => {
    const clamped = Math.max(140, Math.min(760, Math.round(next)));
    setChatHeight(clamped);
    try {
      window.localStorage.setItem("oxhunter_orch_chat_height", String(clamped));
    } catch {
      // Ignore storage write errors
    }
  }, []);

  const handleResizePointerDown = (e: React.PointerEvent<HTMLDivElement>) => {
    e.preventDefault();
    draggingRef.current = { startY: e.clientY, startHeight: chatHeight };
    const onMove = (ev: PointerEvent) => {
      if (!draggingRef.current) return;
      const delta = ev.clientY - draggingRef.current.startY;
      updateChatHeight(draggingRef.current.startHeight + delta);
    };
    const onUp = () => {
      draggingRef.current = null;
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
    };
    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", onUp);
  };

  const loadSummary = useCallback(
    async (silent = false) => {
      if (!silent) setLoading(true);
      else setSyncing(true);
      setApiError(null);
      try {
        const summary = await fetchDashboardSummary(true);
        setData(summary);
        const currentId = activeThreadIdRef.current;
        if (!currentId) {
          let storedId: string | null = null;
          try {
            storedId = window.localStorage.getItem("oxhunter_active_chat_thread_id");
          } catch {
            storedId = null;
          }
          const matchedStored = storedId
            ? summary.orchestrator_threads.find((th) => th.id === storedId)
            : null;
          if (matchedStored) {
            void selectThread(matchedStored.id);
          } else if (summary.active_thread_id) {
            setActiveThreadId(summary.active_thread_id);
            setThreadMessages(summary.orchestrator_messages);
          } else {
            setThreadMessages(summary.orchestrator_messages);
          }
        } else if (summary.active_thread_id === currentId && !sendingChatRef.current) {
          setThreadMessages(summary.orchestrator_messages);
        }
      } catch (err) {
        if (err instanceof ApiError) {
          setApiError(
            err.unreachable
              ? t("common.apiUnreachable", { url: err.detail })
              : err.detail
          );
        } else {
          setApiError(t("auth.errorApiUnreachable"));
        }
        if (!silent) setData(EMPTY_DASHBOARD);
      } finally {
        setLoading(false);
        setSyncing(false);
      }
    },
    [t]
  );

  useEffect(() => {
    void loadSummary(false);
    const interval = setInterval(() => {
      void loadSummary(true);
    }, 5000);
    return () => clearInterval(interval);
  }, [loadSummary]);

  const submitOrchestratorMessage = async () => {
    const text = chatInput.trim();
    if (!text || sendingChat) return;
    setSendingChat(true);
    setChatError(null);
    setChatNotice(null);
    stickToBottomRef.current = true;

    const optimisticOpId = `op-local-${Date.now()}`;
    const optimisticOp: OrchestratorChatMessage = {
      id: optimisticOpId,
      role: "operator",
      message: text,
      engagement_id: chatTargetId || null,
      stage_role: chatStage,
      directive_applied: Boolean(chatTargetId && injectDirective),
      created_at: new Date().toISOString(),
    };
    setThreadMessages((prev) => [...prev, optimisticOp]);
    setChatInput("");
    if (chatTextareaRef.current) {
      chatTextareaRef.current.style.height = "auto";
    }
    setStreamingDraft({ text: "", stage_role: chatStage });
    requestAnimationFrame(() => scrollChatToBottom(true));

    try {
      await streamOrchestratorChat(
        {
          message: text,
          thread_id: activeThreadId,
          engagement_id: chatTargetId || null,
          stage_role: chatStage,
          inject_as_objective: Boolean(chatTargetId && injectDirective),
        },
        {
          onMeta: (meta) => {
            setActiveThreadId(meta.thread_id);
            try {
              window.localStorage.setItem("oxhunter_active_chat_thread_id", meta.thread_id);
            } catch {
              // Ignore storage write errors
            }
            setThreadMessages((prev) =>
              prev.map((m) => (m.id === optimisticOpId ? meta.operator_message : m))
            );
            setStreamingDraft({
              text: "",
              provider: meta.provider,
              model_name: meta.model_name,
              stage_role: chatStage,
            });
          },
          onDelta: (deltaText) => {
            setStreamingDraft((prev) =>
              prev
                ? { ...prev, text: prev.text + deltaText }
                : { text: deltaText, stage_role: chatStage }
            );
          },
          onDone: (done) => {
            setStreamingDraft(null);
            setActiveThreadId(done.thread_id);
            if (done.thread?.messages) {
              setThreadMessages(done.thread.messages);
            } else if (done.reply) {
              setThreadMessages((prev) => [...prev, done.reply as OrchestratorChatMessage]);
            }
            if (done.llm_status !== "ok" && done.llm_error) {
              setChatNotice(
                t("dashboard.orchestratorLlmNotice", {
                  status: done.llm_status,
                  detail: done.llm_error,
                })
              );
            }
            void loadSummary(true);
          },
        }
      );
    } catch (err) {
      setStreamingDraft(null);
      const detail = err instanceof ApiError ? err.detail : t("auth.errorApiUnreachable");
      setChatError(t("common.requestFailed", { detail }));
    } finally {
      setStreamingDraft(null);
      setSendingChat(false);
    }
  };

  const handleSendOrchestrator = async (e: React.FormEvent) => {
    e.preventDefault();
    await submitOrchestratorMessage();
  };

  const handleChatTextareaKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === "Enter") {
      // Shift+Enter, Ctrl+Shift+Enter, or Ctrl+Enter inserts a newline
      if (e.shiftKey || e.ctrlKey || e.metaKey) {
        if (e.ctrlKey || e.metaKey) {
          e.preventDefault();
          const el = e.currentTarget;
          const start = el.selectionStart ?? chatInput.length;
          const end = el.selectionEnd ?? chatInput.length;
          const next = `${chatInput.slice(0, start)}\n${chatInput.slice(end)}`;
          setChatInput(next);
          requestAnimationFrame(() => {
            el.selectionStart = el.selectionEnd = start + 1;
            el.style.height = "auto";
            el.style.height = `${Math.min(160, el.scrollHeight)}px`;
          });
        }
        return;
      }
      // Plain Enter submits
      e.preventDefault();
      void submitOrchestratorMessage();
    }
  };

  const severityChartData = data.severity_breakdown.map((bucket) => ({
    ...bucket,
    label: tDynamic(`status.${bucket.severity}`),
  }));
  const hasVerifiedFindings = data.severity_breakdown.some((b) => b.count > 0);

  const handleDeleteEngagement = async (engId: string, engName: string) => {
    if (
      typeof window !== "undefined" &&
      !window.confirm(t("dashboard.deleteEngagementConfirm", { name: engName }))
    ) {
      return;
    }
    try {
      await deleteEngagement(engId);
      setData((prev) => ({
        ...prev,
        engagements: prev.engagements.filter((item) => item.id !== engId),
      }));
      void loadSummary(true);
    } catch (err) {
      const detail = err instanceof ApiError ? err.detail : t("auth.errorApiUnreachable");
      setApiError(t("common.requestFailed", { detail }));
    }
  };

  return (
    <AppShell
      apiError={apiError}
      onRetry={loadSummary}
      engagements={data.engagements}
    >
      <div className="space-y-6">
        {/* Header */}
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
          <div>
            <div className="flex flex-wrap items-center gap-2.5">
              <h1 className="font-display text-2xl sm:text-3xl font-bold tracking-tight text-white">
                {t("dashboard.pageTitle")}
              </h1>
              <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-md bg-obsidian-card border border-tactical-cyan/35 font-mono text-[11px] text-tactical-cyan">
                <FileJson2 className="h-3.5 w-3.5" />
                <span>
                  {t("dashboard.liveJsonBadge", {
                    file: data.source_file || "command_center.json",
                  })}
                </span>
              </span>
              {data.generated_at && (
                <span className="font-mono text-[11px] text-slate-500">
                  {t("dashboard.liveJsonUpdated", {
                    time: data.generated_at.slice(11, 19),
                  })}
                </span>
              )}
            </div>
            <p className="mt-1 text-sm text-slate-400">{t("dashboard.pageSubtitle")}</p>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => void loadSummary(true)}
              className="inline-flex items-center gap-1.5 px-3 py-2.5 rounded-lg bg-obsidian-card hover:bg-obsidian-elevated border border-obsidian-border text-xs font-mono text-slate-200 transition-colors"
            >
              <RefreshCw className={cn("h-3.5 w-3.5 text-tactical-cyan", syncing && "animate-spin")} />
              <span>{t("dashboard.refreshLiveJson")}</span>
            </button>
            <Link
              href="/engagements/new"
              className="inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg bg-tactical-cyan hover:bg-cyan-400 text-obsidian-root font-semibold text-sm shadow-cyanGlow transition-colors shrink-0"
            >
              <Plus className="h-4 w-4" />
              <span>{t("dashboard.quickLaunch")}</span>
            </Link>
          </div>
        </div>

        {/* Orchestrator Command & AI Steering Console (Top, User-Resizable) */}
        <section className="rounded-xl tactical-card overflow-hidden border-tactical-cyan/25">
          <div className="px-5 py-3.5 border-b border-obsidian-border flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <Bot className="h-5 w-5 text-tactical-cyan shrink-0" />
              <div>
                <h2 className="font-display text-base font-semibold text-white">
                  {t("dashboard.orchestratorTitle")}
                </h2>
                <p className="text-xs text-slate-400">{t("dashboard.orchestratorSubtitle")}</p>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <select
                aria-label={t("dashboard.orchestratorTargetLabel")}
                value={chatTargetId}
                onChange={(e) => setChatTargetId(e.target.value)}
                className="px-2.5 py-1.5 rounded-lg bg-obsidian-root border border-obsidian-border font-mono text-xs text-slate-200 focus:border-tactical-cyan focus:outline-none"
              >
                <option value="">{t("dashboard.orchestratorTargetGlobal")}</option>
                {data.engagements.map((eng) => (
                  <option key={eng.id} value={eng.id}>
                    {eng.name} ({eng.state})
                  </option>
                ))}
              </select>

              <select
                aria-label={t("dashboard.orchestratorStageLabel")}
                value={chatStage}
                onChange={(e) => setChatStage(e.target.value as StageRole)}
                className="px-2.5 py-1.5 rounded-lg bg-obsidian-root border border-obsidian-border font-mono text-xs text-slate-200 focus:border-tactical-cyan focus:outline-none"
              >
                {STAGE_ROLES_ORDER.map((role) => (
                  <option key={role} value={role}>
                    {tDynamic(`roles.${role}`)}
                  </option>
                ))}
              </select>

              <label className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-obsidian-root border border-obsidian-border text-xs font-mono text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={injectDirective}
                  disabled={!chatTargetId}
                  onChange={(e) => setInjectDirective(e.target.checked)}
                  className="accent-cyan-400"
                />
                <span>{t("dashboard.orchestratorInjectToggle")}</span>
              </label>

              <div className="inline-flex items-center rounded-lg bg-obsidian-root border border-obsidian-border overflow-hidden">
                <button
                  type="button"
                  onClick={() => updateChatHeight(chatHeight - 80)}
                  title={t("dashboard.orchestratorHeightDecrease")}
                  aria-label={t("dashboard.orchestratorHeightDecrease")}
                  className="px-2 py-1.5 text-slate-400 hover:text-white hover:bg-obsidian-elevated transition-colors"
                >
                  <Minus className="h-3.5 w-3.5" />
                </button>
                <button
                  type="button"
                  onClick={() => updateChatHeight(chatHeight + 80)}
                  title={t("dashboard.orchestratorHeightIncrease")}
                  aria-label={t("dashboard.orchestratorHeightIncrease")}
                  className="px-2 py-1.5 text-slate-400 hover:text-white hover:bg-obsidian-elevated border-l border-obsidian-border transition-colors"
                >
                  <Plus className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          </div>

          <div className="flex flex-col lg:flex-row">
            {/* Persistent Conversation History Switcher */}
            <aside
              style={{ height: `${chatHeight}px` }}
              className="lg:w-64 shrink-0 border-b lg:border-b-0 lg:border-r border-obsidian-border bg-[#070A10] flex flex-col overflow-hidden"
            >
              <div className="px-3 py-2 border-b border-obsidian-border flex items-center justify-between gap-2 shrink-0">
                <div className="flex items-center gap-1.5 text-[11px] font-mono uppercase tracking-wider text-slate-400">
                  <MessageSquare className="h-3.5 w-3.5 text-tactical-cyan" />
                  <span>{t("dashboard.orchestratorThreadsTitle")}</span>
                </div>
                <button
                  type="button"
                  onClick={handleNewThread}
                  className="inline-flex items-center gap-1 px-2 py-1 rounded-md bg-tactical-cyan/15 hover:bg-tactical-cyan/25 border border-tactical-cyan/40 text-[11px] font-mono text-tactical-cyan transition-colors"
                >
                  <Plus className="h-3 w-3" />
                  <span>{t("dashboard.orchestratorNewThread")}</span>
                </button>
              </div>

              <div className="flex-1 overflow-y-auto p-2 space-y-1.5">
                {data.orchestrator_threads.length === 0 ? (
                  <div className="p-3 text-center font-mono text-[11px] text-slate-500">
                    {t("dashboard.orchestratorThreadsEmpty")}
                  </div>
                ) : (
                  data.orchestrator_threads.map((th) => {
                    const isActive = activeThreadId === th.id;
                    return (
                      <div
                        key={th.id}
                        role="button"
                        tabIndex={0}
                        onClick={() => void selectThread(th.id)}
                        onKeyDown={(ev) => {
                          if (ev.key === "Enter" || ev.key === " ") {
                            ev.preventDefault();
                            void selectThread(th.id);
                          }
                        }}
                        className={cn(
                          "group p-2.5 rounded-lg border cursor-pointer transition-colors space-y-1",
                          isActive
                            ? "bg-tactical-cyan/12 border-tactical-cyan/45 text-white"
                            : "bg-obsidian-card/60 border-obsidian-border text-slate-300 hover:bg-obsidian-elevated"
                        )}
                      >
                        <div className="flex items-start justify-between gap-1.5">
                          <div className="text-xs font-medium leading-snug truncate">
                            {th.title}
                          </div>
                          <button
                            type="button"
                            onClick={(ev) => void handleDeleteThread(th.id, ev)}
                            title={t("dashboard.orchestratorThreadDelete")}
                            aria-label={t("dashboard.orchestratorThreadDelete")}
                            className="opacity-0 group-hover:opacity-100 p-0.5 rounded text-slate-500 hover:text-tactical-crimson transition-opacity shrink-0"
                          >
                            <Trash2 className="h-3 w-3" />
                          </button>
                        </div>
                        <div className="flex items-center justify-between gap-2 font-mono text-[10px] text-slate-500">
                          <span>
                            {t("dashboard.orchestratorThreadMessages", {
                              count: th.message_count,
                            })}
                          </span>
                          <span>{th.updated_at ? th.updated_at.slice(11, 16) : ""}</span>
                        </div>
                      </div>
                    );
                  })
                )}
              </div>
            </aside>

            {/* Active Conversation Stream */}
            <div
              ref={chatScrollRef}
              onScroll={handleChatScroll}
              style={{ height: `${chatHeight}px` }}
              className="flex-1 p-4 space-y-2.5 overflow-y-auto bg-[#080B12] font-mono text-xs"
            >
              {loadingThread ? (
                <div className="h-full flex items-center justify-center text-slate-400">
                  {t("app.loading")}
                </div>
              ) : threadMessages.length === 0 && !streamingDraft ? (
                <div className="h-full flex items-center justify-center text-center text-slate-500">
                  {t("dashboard.orchestratorEmpty")}
                </div>
              ) : (
                <>
                  {threadMessages.map((msg) => {
                    const isOp = msg.role === "operator";
                    return (
                      <div
                        key={msg.id}
                        className={cn(
                          "p-3 rounded-lg border space-y-1.5",
                          isOp
                            ? "bg-tactical-cyan/8 border-tactical-cyan/35 ml-6"
                            : "bg-obsidian-card border-obsidian-border mr-6"
                        )}
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                          <div className="flex items-center gap-2">
                            {isOp ? (
                              <UserIcon className="h-3.5 w-3.5 text-tactical-cyan" />
                            ) : (
                              <Bot className="h-3.5 w-3.5 text-tactical-emerald" />
                            )}
                            <span
                              className={
                                isOp
                                  ? "text-tactical-cyan font-semibold"
                                  : "text-tactical-emerald font-semibold"
                              }
                            >
                              {isOp
                                ? t("dashboard.orchestratorOperatorLabel")
                                : t("dashboard.orchestratorAgentLabel")}
                            </span>
                            <span className="px-1.5 py-0.5 rounded bg-obsidian-root border border-obsidian-border text-slate-400">
                              {tDynamic(`roles.${msg.stage_role}`)}
                            </span>
                            {msg.provider && msg.model_name && (
                              <span className="px-1.5 py-0.5 rounded bg-tactical-indigo/20 border border-tactical-indigo/40 text-indigo-200">
                                {msg.provider}/{msg.model_name}
                              </span>
                            )}
                            {msg.directive_applied && (
                              <span className="px-1.5 py-0.5 rounded bg-tactical-emerald/15 border border-tactical-emerald/40 text-tactical-emerald">
                                {t("dashboard.orchestratorDirectiveApplied")}
                              </span>
                            )}
                          </div>
                          <span className="text-slate-500">
                            {msg.created_at ? msg.created_at.slice(11, 19) : ""}
                          </span>
                        </div>
                        <MarkdownMessage content={msg.message} />
                      </div>
                    );
                  })}

                  {streamingDraft && (
                    <div className="p-3 rounded-lg border bg-obsidian-card border-tactical-emerald/45 mr-6 space-y-1.5">
                      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                        <div className="flex items-center gap-2">
                          <Bot className="h-3.5 w-3.5 text-tactical-emerald animate-pulse" />
                          <span className="text-tactical-emerald font-semibold">
                            {t("dashboard.orchestratorAgentLabel")}
                          </span>
                          <span className="px-1.5 py-0.5 rounded bg-obsidian-root border border-obsidian-border text-slate-400">
                            {tDynamic(`roles.${streamingDraft.stage_role}`)}
                          </span>
                          {streamingDraft.provider && streamingDraft.model_name && (
                            <span className="px-1.5 py-0.5 rounded bg-tactical-indigo/20 border border-tactical-indigo/40 text-indigo-200">
                              {streamingDraft.provider}/{streamingDraft.model_name}
                            </span>
                          )}
                          <span className="px-1.5 py-0.5 rounded bg-tactical-emerald/15 border border-tactical-emerald/40 text-tactical-emerald animate-pulse">
                            {t("dashboard.orchestratorStreamingBadge")}
                          </span>
                        </div>
                      </div>
                      <MarkdownMessage content={streamingDraft.text} streaming />
                    </div>
                  )}
                </>
              )}
            </div>
          </div>

          {chatNotice && (
            <div className="px-4 py-2 bg-tactical-amber/12 border-t border-tactical-amber/35 text-xs font-mono text-tactical-amber">
              {chatNotice}
            </div>
          )}
          {chatError && (
            <div className="px-4 py-2 bg-tactical-crimson/12 border-t border-tactical-crimson/35 text-xs font-mono text-tactical-crimson">
              {chatError}
            </div>
          )}

          <form
            onSubmit={handleSendOrchestrator}
            className="p-3.5 border-t border-obsidian-border bg-obsidian-card space-y-2.5"
          >
            <div className="flex flex-wrap items-center gap-1.5">
              {[
                t("dashboard.orchestratorQuickStatus"),
                t("dashboard.orchestratorQuickIdor"),
                t("dashboard.orchestratorQuickAuth"),
              ].map((prompt) => (
                <button
                  key={prompt}
                  type="button"
                  onClick={() => setChatInput(prompt)}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-obsidian-root hover:bg-obsidian-elevated border border-obsidian-border text-[11px] font-mono text-slate-300 transition-colors"
                >
                  <Sparkles className="h-3 w-3 text-tactical-cyan" />
                  <span>{prompt}</span>
                </button>
              ))}
            </div>

            <div className="flex flex-col sm:flex-row items-end gap-2">
              <div className="flex-1 w-full space-y-1">
                <textarea
                  ref={chatTextareaRef}
                  rows={2}
                  value={chatInput}
                  onChange={(e) => {
                    setChatInput(e.target.value);
                    e.currentTarget.style.height = "auto";
                    e.currentTarget.style.height = `${Math.min(160, e.currentTarget.scrollHeight)}px`;
                  }}
                  onKeyDown={handleChatTextareaKeyDown}
                  placeholder={t("dashboard.orchestratorPlaceholder")}
                  disabled={sendingChat}
                  className="w-full px-3 py-2 rounded-lg bg-obsidian-root border border-obsidian-border font-mono text-xs text-white placeholder:text-slate-600 focus:border-tactical-cyan focus:outline-none resize-none leading-relaxed"
                />
                <div className="text-[10px] font-mono text-slate-500">
                  {t("dashboard.orchestratorKeyHint")}
                </div>
              </div>
              <button
                type="submit"
                disabled={sendingChat || !chatInput.trim()}
                className="inline-flex items-center justify-center gap-1.5 px-4 py-2.5 rounded-lg bg-tactical-cyan hover:bg-cyan-400 text-obsidian-root font-semibold text-xs disabled:opacity-45 shrink-0 mb-5 sm:mb-4"
              >
                <Send className="h-3.5 w-3.5" />
                <span>
                  {sendingChat ? t("dashboard.orchestratorSending") : t("dashboard.orchestratorSend")}
                </span>
              </button>
            </div>
          </form>

          {/* Drag Resize Handle */}
          <div
            role="separator"
            aria-orientation="horizontal"
            aria-label={t("dashboard.orchestratorResizeHint")}
            title={t("dashboard.orchestratorResizeHint")}
            onPointerDown={handleResizePointerDown}
            className="h-3.5 bg-[#0A0F1A] hover:bg-tactical-cyan/15 border-t border-obsidian-border cursor-ns-resize select-none flex items-center justify-center transition-colors group"
          >
            <GripHorizontal className="h-3.5 w-3.5 text-slate-600 group-hover:text-tactical-cyan" />
          </div>
        </section>

        {/* KPI Strip */}
        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
          <div className="p-5 rounded-xl tactical-card">
            <div className="flex items-center justify-between">
              <span className="text-xs font-mono uppercase tracking-wider text-slate-400">
                {t("dashboard.kpiActiveHunts")}
              </span>
              <Activity className="h-4 w-4 text-tactical-cyan" />
            </div>
            <div className="mt-3 font-display text-3xl font-bold text-white">
              {loading ? "—" : data.active_hunts}
            </div>
            <div className="mt-1.5 text-xs font-mono text-tactical-cyan">
              {t("dashboard.kpiActiveHuntsSub", { waves: data.running_waves })}
            </div>
          </div>

          <div className="p-5 rounded-xl tactical-card">
            <div className="flex items-center justify-between">
              <span className="text-xs font-mono uppercase tracking-wider text-slate-400">
                {t("dashboard.kpiVerifiedFindings")}
              </span>
              <ShieldCheck className="h-4 w-4 text-tactical-emerald" />
            </div>
            <div className="mt-3 font-display text-3xl font-bold text-white">
              {loading ? "—" : data.verified_findings}
            </div>
            <div className="mt-1.5 text-xs font-mono text-tactical-emerald">
              {t("dashboard.kpiVerifiedFindingsSub", {
                critical: data.critical_findings,
                high: data.high_findings,
              })}
            </div>
          </div>

          <div className="p-5 rounded-xl tactical-card">
            <div className="flex items-center justify-between">
              <span className="text-xs font-mono uppercase tracking-wider text-slate-400">
                {t("dashboard.kpiGuardrailBlocks")}
              </span>
              <ShieldAlert className="h-4 w-4 text-tactical-violet" />
            </div>
            <div className="mt-3 font-display text-3xl font-bold text-white">
              {loading ? "—" : data.blocked_guardrail_events}
            </div>
            <div className="mt-1.5 text-xs font-mono text-tactical-violet">
              {t("dashboard.kpiGuardrailBlocksSub")}
            </div>
          </div>

          <div className="p-5 rounded-xl tactical-card">
            <div className="flex items-center justify-between">
              <span className="text-xs font-mono uppercase tracking-wider text-slate-400">
                {t("dashboard.kpiTokenSpend")}
              </span>
              <Cpu className="h-4 w-4 text-tactical-indigo" />
            </div>
            <div className="mt-3 font-display text-3xl font-bold text-white">
              {loading ? "—" : formatCurrency(data.total_token_spend_usd)}
            </div>
            <div className="mt-1.5 text-xs font-mono text-slate-400">
              {t("dashboard.kpiTokenSpendSub", {
                tokens: formatCompactNumber(data.total_tokens_used),
              })}
            </div>
          </div>
        </div>

        {/* Charts Row */}
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
          {/* RPS & Guardrail Enforcement Chart */}
          <div className="xl:col-span-8 p-5 rounded-xl tactical-card">
            <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
              <div>
                <h2 className="font-display text-base font-semibold text-white">
                  {t("dashboard.chartTelemetryTitle")}
                </h2>
                <p className="text-xs text-slate-400">{t("dashboard.chartTelemetrySubtitle")}</p>
              </div>
              <div className="flex items-center gap-4 text-xs font-mono">
                <span className="flex items-center gap-1.5 text-tactical-cyan">
                  <span className="h-2 w-2 rounded-full bg-tactical-cyan" />
                  {t("dashboard.legendAllowedRps")}
                </span>
                <span className="flex items-center gap-1.5 text-tactical-violet">
                  <span className="h-2 w-2 rounded-full bg-tactical-violet" />
                  {t("dashboard.legendBlockedEvents")}
                </span>
              </div>
            </div>

            {data.telemetry_series.length === 0 ? (
              <div className="h-64 w-full rounded-lg bg-obsidian-root/70 border border-dashed border-obsidian-border flex items-center justify-center p-6 text-center text-xs font-mono text-slate-500">
                {loading ? t("app.loading") : t("dashboard.chartTelemetryEmpty")}
              </div>
            ) : (
              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart
                    data={data.telemetry_series}
                    margin={{ top: 8, right: 12, left: -16, bottom: 0 }}
                  >
                    <defs>
                      <linearGradient id="rpsFill" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#06B6D4" stopOpacity={0.35} />
                        <stop offset="95%" stopColor="#06B6D4" stopOpacity={0} />
                      </linearGradient>
                      <linearGradient id="blockFill" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#A855F7" stopOpacity={0.35} />
                        <stop offset="95%" stopColor="#A855F7" stopOpacity={0} />
                      </linearGradient>
                    </defs>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1C2536" />
                    <XAxis dataKey="time" stroke="#64748B" fontSize={11} fontFamily="var(--font-mono)" />
                    <YAxis stroke="#64748B" fontSize={11} fontFamily="var(--font-mono)" />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#141B29",
                        border: "1px solid #26344D",
                        borderRadius: "8px",
                        fontSize: "12px",
                        fontFamily: "var(--font-mono)",
                      }}
                    />
                    <Area
                      type="monotone"
                      dataKey="allowed_rps"
                      name={t("dashboard.legendAllowedRps")}
                      stroke="#06B6D4"
                      strokeWidth={2}
                      fill="url(#rpsFill)"
                    />
                    <Area
                      type="monotone"
                      dataKey="blocked_events"
                      name={t("dashboard.legendBlockedEvents")}
                      stroke="#A855F7"
                      strokeWidth={2}
                      fill="url(#blockFill)"
                    />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            )}
          </div>

          {/* CVSS Severity Breakdown */}
          <div className="xl:col-span-4 p-5 rounded-xl tactical-card">
            <div className="mb-4">
              <h2 className="font-display text-base font-semibold text-white">
                {t("dashboard.chartSeverityTitle")}
              </h2>
              <p className="text-xs text-slate-400">{t("dashboard.chartSeveritySubtitle")}</p>
            </div>
            {!hasVerifiedFindings ? (
              <div className="h-64 w-full rounded-lg bg-obsidian-root/70 border border-dashed border-obsidian-border flex items-center justify-center p-6 text-center text-xs font-mono text-slate-500">
                {loading ? t("app.loading") : t("dashboard.chartSeverityEmpty")}
              </div>
            ) : (
              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={severityChartData}
                    margin={{ top: 8, right: 12, left: -20, bottom: 0 }}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="#1C2536" vertical={false} />
                    <XAxis dataKey="label" stroke="#94A3B8" fontSize={11} fontFamily="var(--font-mono)" />
                    <YAxis allowDecimals={false} stroke="#64748B" fontSize={11} fontFamily="var(--font-mono)" />
                    <Tooltip
                      cursor={{ fill: "rgba(28, 37, 54, 0.35)" }}
                      contentStyle={{
                        backgroundColor: "#141B29",
                        border: "1px solid #26344D",
                        borderRadius: "8px",
                        fontSize: "12px",
                        fontFamily: "var(--font-mono)",
                      }}
                    />
                    <Bar dataKey="count" radius={[5, 5, 0, 0]} maxBarSize={44}>
                      {severityChartData.map((entry) => (
                        <Cell key={entry.severity} fill={SEVERITY_COLORS[entry.severity]} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            )}
          </div>
        </div>

        {/* Active Engagements Table + Guardrail Interventions */}
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
          <div className="xl:col-span-8 rounded-xl tactical-card overflow-hidden">
            <div className="px-5 py-4 border-b border-obsidian-border flex items-center justify-between">
              <div>
                <h2 className="font-display text-base font-semibold text-white">
                  {t("dashboard.tableTitle")}
                </h2>
                <p className="text-xs text-slate-400">{t("dashboard.tableSubtitle")}</p>
              </div>
              <Zap className="h-4 w-4 text-tactical-cyan" />
            </div>

            {data.engagements.length === 0 ? (
              <div className="p-10 text-center space-y-3">
                <div className="font-display text-base font-semibold text-white">
                  {loading ? t("app.loading") : t("dashboard.tableEmptyTitle")}
                </div>
                {!loading && (
                  <>
                    <p className="text-xs text-slate-400 max-w-md mx-auto">
                      {t("dashboard.tableEmptyDesc")}
                    </p>
                    <Link
                      href="/engagements/new"
                      className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-tactical-cyan/15 hover:bg-tactical-cyan/25 border border-tactical-cyan/40 text-xs font-mono font-semibold text-tactical-cyan"
                    >
                      <Plus className="h-3.5 w-3.5" />
                      <span>{t("dashboard.quickLaunch")}</span>
                    </Link>
                  </>
                )}
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-obsidian-border bg-obsidian-root/60 text-[11px] font-mono uppercase tracking-wider text-slate-500">
                      <th className="py-3 px-4">{t("dashboard.colTarget")}</th>
                      <th className="py-3 px-4">{t("dashboard.colPhase")}</th>
                      <th className="py-3 px-4">{t("dashboard.colCoverage")}</th>
                      <th className="py-3 px-4">{t("dashboard.colFindings")}</th>
                      <th className="py-3 px-4">{t("dashboard.colSpend")}</th>
                      <th className="py-3 px-4 text-right">{t("dashboard.colActions")}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-obsidian-border text-sm">
                    {data.engagements.map((eng) => (
                      <tr key={eng.id} className="hover:bg-obsidian-elevated/55 transition-colors">
                        <td className="py-3.5 px-4">
                          <div className="font-medium text-white">{eng.name}</div>
                          <div className="text-xs font-mono text-slate-500">{eng.target_root}</div>
                        </td>
                        <td className="py-3.5 px-4">
                          <PhaseBadge state={eng.state} />
                        </td>
                        <td className="py-3.5 px-4 font-mono text-xs text-slate-300">
                          {t("dashboard.coverageTripleShort", {
                            mapped: eng.coverage.mapped,
                            deep: eng.coverage.deep,
                            unknown: eng.coverage.unknown,
                          })}
                        </td>
                        <td className="py-3.5 px-4 font-mono text-xs">
                          <span className="text-tactical-emerald font-semibold">
                            {eng.verified_findings}
                          </span>
                          {eng.critical_count > 0 && (
                            <span className="ml-2 px-1.5 py-0.5 rounded bg-tactical-crimson/15 text-tactical-crimson border border-tactical-crimson/35">
                              {eng.critical_count} {t("status.CRITICAL")}
                            </span>
                          )}
                        </td>
                        <td className="py-3.5 px-4 font-mono text-xs text-slate-300">
                          <div>{formatCurrency(eng.token_spend_usd)}</div>
                          <div className="text-slate-500">
                            {eng.live_rps}/{eng.max_rps} {t("common.rpsUnit")}
                          </div>
                        </td>
                        <td className="py-3.5 px-4 text-right">
                          <div className="inline-flex items-center gap-2">
                            <Link
                              href={`/engagements/${eng.id}`}
                              onClick={() => setStoredActiveEngagementId(eng.id)}
                              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md bg-tactical-cyan/12 hover:bg-tactical-cyan/20 text-tactical-cyan border border-tactical-cyan/35 text-xs font-medium transition-colors"
                            >
                              <span>{t("dashboard.openMission")}</span>
                              <ArrowUpRight className="h-3.5 w-3.5" />
                            </Link>
                            <Link
                              href={`/engagements/${eng.id}/findings`}
                              onClick={() => setStoredActiveEngagementId(eng.id)}
                              className="inline-flex items-center px-2.5 py-1.5 rounded-md bg-obsidian-root hover:bg-obsidian-border text-slate-300 border border-obsidian-border text-xs font-medium transition-colors"
                            >
                              {t("dashboard.openFindings")}
                            </Link>
                            <button
                              type="button"
                              onClick={() => void handleDeleteEngagement(eng.id, eng.name)}
                              title={t("dashboard.deleteEngagement")}
                              aria-label={t("dashboard.deleteEngagement")}
                              className="inline-flex items-center p-1.5 rounded-md bg-obsidian-root hover:bg-tactical-crimson/15 text-slate-400 hover:text-tactical-crimson border border-obsidian-border transition-colors"
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {/* Guardrail Interventions Feed */}
          <div className="xl:col-span-4 rounded-xl tactical-card overflow-hidden flex flex-col xl:sticky xl:top-20 xl:self-start xl:max-h-[calc(100vh-6rem)]">
            <div className="px-5 py-4 border-b border-obsidian-border shrink-0">
              <h2 className="font-display text-base font-semibold text-white">
                {t("dashboard.guardrailFeedTitle")}
              </h2>
              <p className="text-xs text-slate-400">{t("dashboard.guardrailFeedSubtitle")}</p>
            </div>
            <div className="p-4 space-y-3 flex-1 overflow-y-auto">
              {data.recent_guardrail_events.length === 0 ? (
                <div className="h-full min-h-[140px] rounded-lg bg-obsidian-root/70 border border-dashed border-obsidian-border flex items-center justify-center p-4 text-center text-xs font-mono text-slate-500">
                  {t("dashboard.guardrailFeedEmpty")}
                </div>
              ) : (
                data.recent_guardrail_events.map((ev) => (
                  <div
                    key={ev.id}
                    className="p-3 rounded-lg bg-obsidian-root border border-tactical-violet/35 space-y-1.5"
                  >
                    <div className="flex items-center justify-between gap-2 text-[11px] font-mono">
                      <span className="px-1.5 py-0.5 rounded bg-tactical-violet/20 text-purple-300 font-semibold">
                        {ev.status_code} {t("common.blocked")}
                      </span>
                      <span className="text-slate-500">{ev.timestamp}</span>
                    </div>
                    <div className="text-xs font-mono text-slate-200 break-all">
                      <span className="text-tactical-cyan mr-1.5">{ev.method}</span>
                      {ev.url}
                    </div>
                    <div className="text-[11px] font-mono text-purple-300/90">{ev.reason}</div>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      </div>
    </AppShell>
  );
}
