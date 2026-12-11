"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import {
  Activity,
  ArrowUpRight,
  Cpu,
  Plus,
  ShieldAlert,
  ShieldCheck,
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
import { PhaseBadge } from "@/components/StatusBadges";
import { useI18n } from "@/lib/i18n";
import { fetchDashboardSummary } from "@/lib/api";
import { DEMO_DASHBOARD } from "@/lib/demo-data";
import type { DashboardSummary, SeverityLevel } from "@/lib/types";
import { formatCompactNumber, formatCurrency } from "@/lib/utils";

const SEVERITY_COLORS: Record<SeverityLevel, string> = {
  CRITICAL: "#F43F5E",
  HIGH: "#F59E0B",
  MEDIUM: "#EAB308",
  LOW: "#06B6D4",
  INFO: "#64748B",
};

export default function CommandCenterPage() {
  const { t, tDynamic } = useI18n();
  const [data, setData] = useState<DashboardSummary>(DEMO_DASHBOARD);
  const [apiLive, setApiLive] = useState(false);

  useEffect(() => {
    let active = true;
    fetchDashboardSummary().then((res) => {
      if (!active) return;
      setData(res.data);
      setApiLive(res.live);
    });
    return () => {
      active = false;
    };
  }, []);

  const severityChartData = data.severity_breakdown.map((bucket) => ({
    ...bucket,
    label: tDynamic(`status.${bucket.severity}`),
  }));

  return (
    <AppShell apiLive={apiLive} activeEngagementId={data.engagements[0]?.id}>
      <div className="space-y-6">
        {/* Header */}
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
          <div>
            <h1 className="font-display text-2xl sm:text-3xl font-bold tracking-tight text-white">
              {t("dashboard.pageTitle")}
            </h1>
            <p className="mt-1 text-sm text-slate-400">{t("dashboard.pageSubtitle")}</p>
          </div>

          <Link
            href="/engagements/new"
            className="inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg bg-tactical-cyan hover:bg-cyan-400 text-obsidian-root font-semibold text-sm shadow-cyanGlow transition-colors shrink-0"
          >
            <Plus className="h-4 w-4" />
            <span>{t("dashboard.quickLaunch")}</span>
          </Link>
        </div>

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
              {data.active_hunts}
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
              {data.verified_findings}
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
              {data.blocked_guardrail_events}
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
              {formatCurrency(data.total_token_spend_usd)}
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

            <div className="h-64 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={data.telemetry_series} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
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
          </div>

          {/* CVSS Severity Breakdown */}
          <div className="xl:col-span-4 p-5 rounded-xl tactical-card">
            <div className="mb-4">
              <h2 className="font-display text-base font-semibold text-white">
                {t("dashboard.chartSeverityTitle")}
              </h2>
              <p className="text-xs text-slate-400">{t("dashboard.chartSeveritySubtitle")}</p>
            </div>
            <div className="h-64 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={severityChartData} margin={{ top: 8, right: 12, left: -20, bottom: 0 }}>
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
                    <tr
                      key={eng.id}
                      className="hover:bg-obsidian-elevated/55 transition-colors"
                    >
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
                            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md bg-tactical-cyan/12 hover:bg-tactical-cyan/20 text-tactical-cyan border border-tactical-cyan/35 text-xs font-medium transition-colors"
                          >
                            <span>{t("dashboard.openMission")}</span>
                            <ArrowUpRight className="h-3.5 w-3.5" />
                          </Link>
                          <Link
                            href={`/engagements/${eng.id}/findings`}
                            className="inline-flex items-center px-2.5 py-1.5 rounded-md bg-obsidian-root hover:bg-obsidian-border text-slate-300 border border-obsidian-border text-xs font-medium transition-colors"
                          >
                            {t("dashboard.openFindings")}
                          </Link>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* Guardrail Interventions Feed */}
          <div className="xl:col-span-4 rounded-xl tactical-card overflow-hidden flex flex-col">
            <div className="px-5 py-4 border-b border-obsidian-border">
              <h2 className="font-display text-base font-semibold text-white">
                {t("dashboard.guardrailFeedTitle")}
              </h2>
              <p className="text-xs text-slate-400">{t("dashboard.guardrailFeedSubtitle")}</p>
            </div>
            <div className="p-4 space-y-3 flex-1">
              {data.recent_guardrail_events.map((ev) => (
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
              ))}
            </div>
          </div>
        </div>
      </div>
    </AppShell>
  );
}
