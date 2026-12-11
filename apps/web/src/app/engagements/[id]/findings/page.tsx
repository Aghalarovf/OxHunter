"use client";

import React, { use, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import {
  ArrowLeft,
  Check,
  Code2,
  Copy,
  Download,
  FileArchive,
  FileCode,
  FileText,
  Search,
  ShieldCheck,
  ShieldX,
} from "lucide-react";
import { AppShell } from "@/components/AppShell";
import { SeverityBadge, VerdictBadge } from "@/components/StatusBadges";
import { useI18n } from "@/lib/i18n";
import { exportEngagementReport, fetchFindings } from "@/lib/api";
import { DEMO_FINDINGS } from "@/lib/demo-data";
import type { FindingRecord, SeverityLevel } from "@/lib/types";
import { cn } from "@/lib/utils";

export default function FindingsReportCenterPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = use(params);
  const { t, tDynamic } = useI18n();

  const [apiLive, setApiLive] = useState(false);
  const [findings, setFindings] = useState<FindingRecord[]>(DEMO_FINDINGS);
  const [bucket, setBucket] = useState<"verified" | "rejected">("verified");
  const [severityFilter, setSeverityFilter] = useState<"ALL" | SeverityLevel>("ALL");
  const [search, setSearch] = useState("");
  const [selectedId, setSelectedId] = useState<string>(DEMO_FINDINGS[0]?.id ?? "");
  const [pocTab, setPocTab] = useState<"curl" | "python">("curl");
  const [copied, setCopied] = useState(false);
  const [exportStatus, setExportStatus] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    fetchFindings(id).then((res) => {
      if (!active) return;
      setApiLive(res.live);
      setFindings(res.data);
      if (res.data[0]) setSelectedId(res.data[0].id);
    });
    return () => {
      active = false;
    };
  }, [id]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return findings.filter((f) => {
      const inBucket =
        bucket === "verified" ? f.verdict === "SURVIVES" : f.verdict !== "SURVIVES";
      if (!inBucket) return false;
      if (severityFilter !== "ALL" && f.severity !== severityFilter) return false;
      if (!q) return true;
      return (
        f.title.toLowerCase().includes(q) ||
        f.endpoint.toLowerCase().includes(q) ||
        f.cwe.toLowerCase().includes(q) ||
        f.category.toLowerCase().includes(q)
      );
    });
  }, [findings, bucket, severityFilter, search]);

  const activeFinding = useMemo(
    () => filtered.find((f) => f.id === selectedId) ?? filtered[0] ?? null,
    [filtered, selectedId]
  );

  const handleCopyPoc = async () => {
    if (!activeFinding) return;
    const text = pocTab === "curl" ? activeFinding.poc_curl : activeFinding.poc_python;
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Ignore clipboard permission errors
    }
  };

  const handleExport = async (format: "markdown" | "pdf" | "poc" | "zip") => {
    setExportStatus(t("findings.exporting", { format: format.toUpperCase() }));
    const res = await exportEngagementReport(id, format, findings);
    setExportStatus(t("findings.exportReady", { filename: res.filename }));
    setTimeout(() => setExportStatus(null), 3500);
  };

  const verifiedCount = findings.filter((f) => f.verdict === "SURVIVES").length;
  const rejectedCount = findings.length - verifiedCount;

  return (
    <AppShell apiLive={apiLive} activeEngagementId={id}>
      <div className="space-y-5">
        {/* Header & Multi-Format Export Strip */}
        <div className="flex flex-col xl:flex-row xl:items-center xl:justify-between gap-4">
          <div className="space-y-1">
            <Link
              href={`/engagements/${id}`}
              className="inline-flex items-center gap-1.5 text-xs font-mono text-tactical-cyan hover:underline"
            >
              <ArrowLeft className="h-3.5 w-3.5" />
              <span>{t("findings.backToMission")}</span>
            </Link>
            <h1 className="font-display text-2xl sm:text-3xl font-bold text-white">
              {t("findings.pageTitle")}
            </h1>
            <p className="text-sm text-slate-400">{t("findings.pageSubtitle")}</p>
          </div>

          <div className="p-3 rounded-xl tactical-card flex flex-wrap items-center gap-2">
            <span className="text-[11px] font-mono uppercase text-slate-500 mr-1">
              {t("findings.exportGroupTitle")}:
            </span>
            <button
              type="button"
              onClick={() => handleExport("markdown")}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-obsidian-root hover:bg-obsidian-elevated border border-obsidian-border text-xs font-mono text-tactical-cyan"
            >
              <FileText className="h-3.5 w-3.5" />
              <span>{t("findings.exportMarkdown")}</span>
            </button>
            <button
              type="button"
              onClick={() => handleExport("pdf")}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-obsidian-root hover:bg-obsidian-elevated border border-obsidian-border text-xs font-mono text-indigo-300"
            >
              <Download className="h-3.5 w-3.5" />
              <span>{t("findings.exportPdf")}</span>
            </button>
            <button
              type="button"
              onClick={() => handleExport("poc")}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-obsidian-root hover:bg-obsidian-elevated border border-obsidian-border text-xs font-mono text-tactical-emerald"
            >
              <FileCode className="h-3.5 w-3.5" />
              <span>{t("findings.exportPoc")}</span>
            </button>
            <button
              type="button"
              onClick={() => handleExport("zip")}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-tactical-cyan/15 hover:bg-tactical-cyan/25 border border-tactical-cyan/45 text-xs font-mono font-semibold text-tactical-cyan"
            >
              <FileArchive className="h-3.5 w-3.5" />
              <span>{t("findings.exportZip")}</span>
            </button>
          </div>
        </div>

        {exportStatus && (
          <div className="px-4 py-2.5 rounded-lg bg-tactical-emerald/12 border border-tactical-emerald/40 text-xs font-mono text-tactical-emerald">
            {exportStatus}
          </div>
        )}

        {/* Filter Bar */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 p-1 rounded-lg bg-obsidian-card border border-obsidian-border">
            <button
              type="button"
              onClick={() => setBucket("verified")}
              className={cn(
                "inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-semibold transition-colors",
                bucket === "verified"
                  ? "bg-tactical-emerald/18 text-tactical-emerald"
                  : "text-slate-400 hover:text-slate-200"
              )}
            >
              <ShieldCheck className="h-3.5 w-3.5" />
              <span>
                {t("findings.tabVerified")} ({verifiedCount})
              </span>
            </button>
            <button
              type="button"
              onClick={() => setBucket("rejected")}
              className={cn(
                "inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-semibold transition-colors",
                bucket === "rejected"
                  ? "bg-tactical-crimson/18 text-tactical-crimson"
                  : "text-slate-400 hover:text-slate-200"
              )}
            >
              <ShieldX className="h-3.5 w-3.5" />
              <span>
                {t("findings.tabRejected")} ({rejectedCount})
              </span>
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value as "ALL" | SeverityLevel)}
              aria-label={t("findings.filterSeverity")}
              className="px-3 py-2 rounded-lg bg-obsidian-card border border-obsidian-border font-mono text-xs text-slate-200"
            >
              <option value="ALL">{t("common.all")}</option>
              {(["CRITICAL", "HIGH", "MEDIUM", "LOW"] as const).map((sev) => (
                <option key={sev} value={sev}>
                  {tDynamic(`status.${sev}`)}
                </option>
              ))}
            </select>

            <div className="relative">
              <Search className="h-3.5 w-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder={t("findings.searchPlaceholder")}
                className="pl-8 pr-3 py-2 w-64 rounded-lg bg-obsidian-card border border-obsidian-border text-xs text-white placeholder:text-slate-600 focus:border-tactical-cyan focus:outline-none"
              />
            </div>
          </div>
        </div>

        {/* Split Findings List + Inspector */}
        {filtered.length === 0 ? (
          <div className="p-12 rounded-xl tactical-card text-center space-y-2">
            <div className="font-display text-lg font-semibold text-white">
              {t("findings.emptyStateTitle")}
            </div>
            <p className="text-sm text-slate-400">{t("findings.emptyStateDesc")}</p>
          </div>
        ) : (
          <div className="grid xl:grid-cols-12 gap-4">
            {/* List */}
            <div className="xl:col-span-4 space-y-2.5">
              {filtered.map((item) => {
                const isSelected = activeFinding?.id === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setSelectedId(item.id)}
                    className={cn(
                      "w-full p-4 rounded-xl border text-left space-y-2.5 transition-colors",
                      isSelected
                        ? "bg-obsidian-elevated border-tactical-cyan/55 shadow-cyanGlow"
                        : "bg-obsidian-card border-obsidian-border hover:border-obsidian-borderStrong"
                    )}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <SeverityBadge severity={item.severity} />
                      <VerdictBadge verdict={item.verdict} />
                    </div>
                    <div className="font-display text-sm font-semibold text-white leading-snug">
                      {item.title}
                    </div>
                    <div className="font-mono text-[11px] text-tactical-cyan truncate">
                      {item.method} {item.endpoint}
                    </div>
                    <div className="flex items-center justify-between text-[11px] font-mono text-slate-500">
                      <span>
                        {t("findings.cvssLabel")}: {item.cvss_score}
                      </span>
                      <span>{item.cwe}</span>
                    </div>
                  </button>
                );
              })}
            </div>

            {/* Detail Workspace */}
            {activeFinding && (
              <div className="xl:col-span-8 space-y-4">
                <div className="p-5 rounded-xl tactical-card space-y-4">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="space-y-1.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <SeverityBadge severity={activeFinding.severity} />
                        <VerdictBadge verdict={activeFinding.verdict} />
                        <span className="px-2 py-0.5 rounded bg-obsidian-root border border-obsidian-border font-mono text-[11px] text-slate-300">
                          {t("findings.cvssLabel")} {activeFinding.cvss_score}
                        </span>
                        <span className="px-2 py-0.5 rounded bg-obsidian-root border border-obsidian-border font-mono text-[11px] text-tactical-cyan">
                          {activeFinding.cwe}
                        </span>
                      </div>
                      <h2 className="font-display text-xl font-bold text-white">
                        {activeFinding.title}
                      </h2>
                      <div className="font-mono text-xs text-slate-400">
                        {activeFinding.method} {activeFinding.endpoint} · {activeFinding.cvss_vector}
                      </div>
                    </div>
                  </div>

                  {/* Step 2 Verdicts */}
                  <div className="flex flex-wrap gap-2">
                    <span
                      className={cn(
                        "px-2.5 py-1 rounded-md border text-xs font-mono",
                        activeFinding.replay_passed
                          ? "bg-tactical-emerald/12 border-tactical-emerald/40 text-tactical-emerald"
                          : "bg-tactical-amber/12 border-tactical-amber/40 text-tactical-amber"
                      )}
                    >
                      {activeFinding.replay_passed
                        ? t("findings.badgeReplayPass")
                        : t("findings.badgeHypothesis")}
                    </span>
                    <span
                      className={cn(
                        "px-2.5 py-1 rounded-md border text-xs font-mono",
                        activeFinding.critic_passed
                          ? "bg-tactical-emerald/12 border-tactical-emerald/40 text-tactical-emerald"
                          : "bg-tactical-crimson/12 border-tactical-crimson/40 text-tactical-crimson"
                      )}
                    >
                      {activeFinding.critic_passed
                        ? t("findings.badgeCriticPass")
                        : t("findings.badgeRejected")}
                    </span>
                  </div>

                  <div className="grid md:grid-cols-2 gap-4 pt-2 border-t border-obsidian-border">
                    <div>
                      <div className="text-xs font-mono uppercase text-slate-400">
                        {t("findings.impactTitle")}
                      </div>
                      <p className="mt-1.5 text-sm text-slate-200 leading-relaxed">
                        {activeFinding.impact_summary}
                      </p>
                    </div>
                    <div>
                      <div className="text-xs font-mono uppercase text-slate-400">
                        {t("findings.criticNotesTitle")}
                      </div>
                      <p className="mt-1.5 text-sm text-slate-300 leading-relaxed">
                        {activeFinding.critic_notes}
                      </p>
                    </div>
                  </div>
                </div>

                {/* Side-by-Side HTTP Request/Response Diff */}
                <div className="p-5 rounded-xl tactical-card space-y-3">
                  <div>
                    <h3 className="font-display text-base font-semibold text-white">
                      {t("findings.httpDiffTitle")}
                    </h3>
                    <p className="text-xs text-slate-400">{t("findings.httpDiffSubtitle")}</p>
                  </div>

                  <div className="grid lg:grid-cols-2 gap-3">
                    <div className="rounded-lg bg-obsidian-root border border-obsidian-border overflow-hidden">
                      <div className="px-3 py-2 border-b border-obsidian-border bg-obsidian-card text-[11px] font-mono text-tactical-cyan">
                        {t("findings.actorARequest")}
                      </div>
                      <pre className="p-3.5 text-xs font-mono text-slate-300 overflow-x-auto leading-relaxed">
                        {activeFinding.actor_a_http}
                      </pre>
                    </div>

                    <div className="rounded-lg bg-obsidian-root border border-tactical-crimson/40 overflow-hidden">
                      <div className="px-3 py-2 border-b border-tactical-crimson/35 bg-tactical-crimson/10 text-[11px] font-mono text-tactical-crimson">
                        {t("findings.actorBRequest")}
                      </div>
                      <pre className="p-3.5 text-xs font-mono text-rose-100 overflow-x-auto leading-relaxed">
                        {activeFinding.actor_b_http}
                      </pre>
                    </div>
                  </div>
                </div>

                {/* Reproducible PoC Viewer */}
                <div className="p-5 rounded-xl tactical-card space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <Code2 className="h-4 w-4 text-tactical-cyan" />
                      <h3 className="font-display text-base font-semibold text-white">
                        {t("findings.pocViewerTitle")}
                      </h3>
                    </div>

                    <div className="flex items-center gap-2">
                      <div className="flex p-0.5 rounded-lg bg-obsidian-root border border-obsidian-border text-xs font-mono">
                        <button
                          type="button"
                          onClick={() => setPocTab("curl")}
                          className={`px-2.5 py-1 rounded ${
                            pocTab === "curl"
                              ? "bg-tactical-cyan/20 text-tactical-cyan"
                              : "text-slate-400"
                          }`}
                        >
                          {t("findings.pocTabCurl")}
                        </button>
                        <button
                          type="button"
                          onClick={() => setPocTab("python")}
                          className={`px-2.5 py-1 rounded ${
                            pocTab === "python"
                              ? "bg-tactical-cyan/20 text-tactical-cyan"
                              : "text-slate-400"
                          }`}
                        >
                          {t("findings.pocTabPython")}
                        </button>
                      </div>

                      <button
                        type="button"
                        onClick={handleCopyPoc}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-obsidian-elevated hover:bg-obsidian-border border border-obsidian-borderStrong text-xs font-mono text-white"
                      >
                        {copied ? (
                          <>
                            <Check className="h-3.5 w-3.5 text-tactical-emerald" />
                            <span>{t("common.copied")}</span>
                          </>
                        ) : (
                          <>
                            <Copy className="h-3.5 w-3.5 text-tactical-cyan" />
                            <span>{t("findings.copyPoc")}</span>
                          </>
                        )}
                      </button>
                    </div>
                  </div>

                  <pre className="p-4 rounded-lg bg-obsidian-root border border-obsidian-border font-mono text-xs text-cyan-100 overflow-x-auto leading-relaxed">
                    {pocTab === "curl" ? activeFinding.poc_curl : activeFinding.poc_python}
                  </pre>
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </AppShell>
  );
}
