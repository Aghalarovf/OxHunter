"use client";

import React, { useMemo, useState } from "react";
import { FileCode2, ShieldAlert } from "lucide-react";
import { useI18n } from "@/lib/i18n";
import type { OxBurpJsEntry, TrafficRecord } from "@/lib/types";
import { cn } from "@/lib/utils";

export function TrafficOxBurpFeed({
  traffic,
  jsFiles,
}: {
  traffic: TrafficRecord[];
  jsFiles: OxBurpJsEntry[];
}) {
  const { t } = useI18n();
  const [onlyBlocked, setOnlyBlocked] = useState(false);

  const visibleTraffic = useMemo(
    () => (onlyBlocked ? traffic.filter((tr) => tr.verdict !== "allowed") : traffic),
    [traffic, onlyBlocked]
  );

  return (
    <div className="grid xl:grid-cols-12 gap-4">
      {/* Safety Proxy & Burp HTTP History */}
      <div className="xl:col-span-8 rounded-xl tactical-card overflow-hidden">
        <div className="px-5 py-4 border-b border-obsidian-border flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="font-display text-base font-semibold text-white">
              {t("mission.trafficTableTitle")}
            </h3>
            <p className="text-xs text-slate-400">{t("mission.trafficTableSubtitle")}</p>
          </div>

          <div className="flex items-center gap-1.5 p-1 rounded-lg bg-obsidian-root border border-obsidian-border text-xs font-mono">
            <button
              type="button"
              onClick={() => setOnlyBlocked(false)}
              className={`px-2.5 py-1 rounded ${
                !onlyBlocked ? "bg-tactical-cyan/15 text-tactical-cyan" : "text-slate-400"
              }`}
            >
              {t("mission.trafficFilterAll")}
            </button>
            <button
              type="button"
              onClick={() => setOnlyBlocked(true)}
              className={`px-2.5 py-1 rounded ${
                onlyBlocked ? "bg-tactical-violet/20 text-purple-300" : "text-slate-400"
              }`}
            >
              {t("mission.trafficFilterBlocked")}
            </button>
          </div>
        </div>

        {visibleTraffic.length === 0 ? (
          <div className="p-10 text-center text-xs font-mono text-slate-500">
            {t("mission.trafficEmpty")}
          </div>
        ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-obsidian-border bg-obsidian-root/70 text-[11px] font-mono uppercase tracking-wider text-slate-500">
                <th className="py-2.5 px-3.5">{t("mission.trafficColTime")}</th>
                <th className="py-2.5 px-3.5">{t("mission.trafficColMethod")}</th>
                <th className="py-2.5 px-3.5">{t("mission.trafficColUrl")}</th>
                <th className="py-2.5 px-3.5">{t("mission.trafficColActor")}</th>
                <th className="py-2.5 px-3.5">{t("mission.trafficColStatus")}</th>
                <th className="py-2.5 px-3.5">{t("mission.trafficColVerdict")}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-obsidian-border text-xs font-mono">
              {visibleTraffic.map((row) => {
                const isBlocked = row.verdict !== "allowed";
                return (
                  <tr
                    key={row.id}
                    className={cn(
                      "transition-colors",
                      isBlocked
                        ? "bg-tactical-violet/8 hover:bg-tactical-violet/14"
                        : "hover:bg-obsidian-elevated/50"
                    )}
                  >
                    <td className="py-3 px-3.5 text-slate-500 whitespace-nowrap">
                      {row.timestamp}
                    </td>
                    <td className="py-3 px-3.5">
                      <span className="px-1.5 py-0.5 rounded bg-obsidian-root border border-obsidian-border text-tactical-cyan">
                        {row.method}
                      </span>
                    </td>
                    <td className="py-3 px-3.5 text-slate-200 max-w-xs truncate" title={row.url}>
                      {row.url}
                    </td>
                    <td className="py-3 px-3.5 text-slate-400 whitespace-nowrap">{row.actor}</td>
                    <td className="py-3 px-3.5">
                      <span
                        className={cn(
                          "px-1.5 py-0.5 rounded font-semibold",
                          row.status_code === 403
                            ? "bg-tactical-violet/25 text-purple-200"
                            : row.status_code >= 200 && row.status_code < 300
                            ? "bg-tactical-emerald/15 text-tactical-emerald"
                            : "bg-tactical-amber/15 text-tactical-amber"
                        )}
                      >
                        {row.status_code}
                      </span>
                    </td>
                    <td className="py-3 px-3.5">
                      {isBlocked ? (
                        <div className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded bg-tactical-violet/20 border border-tactical-violet/50 text-purple-200 text-[11px]">
                          <ShieldAlert className="h-3 w-3 shrink-0" />
                          <span>{row.block_reason || t("mission.trafficPolicyBlockedBadge")}</span>
                        </div>
                      ) : (
                        <span className="text-tactical-emerald">
                          {t("common.allowed")} · {row.latency_ms}
                          {t("common.msUnit")}
                        </span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        )}
      </div>

      {/* OxBurp JS-Files Panel */}
      <div className="xl:col-span-4 rounded-xl tactical-card overflow-hidden flex flex-col xl:sticky xl:top-20 xl:self-start xl:max-h-[calc(100vh-6rem)]">
        <div className="px-5 py-4 border-b border-obsidian-border shrink-0">
          <div className="flex items-center gap-2">
            <FileCode2 className="h-4 w-4 text-tactical-cyan" />
            <h3 className="font-display text-base font-semibold text-white">
              {t("mission.oxburpJsTitle")}
            </h3>
          </div>
          <p className="mt-0.5 text-xs text-slate-400">{t("mission.oxburpJsSubtitle")}</p>
        </div>

        <div className="p-4 space-y-3 flex-1 overflow-y-auto">
          {jsFiles.length === 0 ? (
            <div className="h-full min-h-[140px] rounded-lg bg-obsidian-root/70 border border-dashed border-obsidian-border flex items-center justify-center p-4 text-center text-xs font-mono text-slate-500">
              {t("mission.oxburpJsEmpty")}
            </div>
          ) : (
            jsFiles.map((entry) => (
            <div
              key={entry.id}
              className="p-3.5 rounded-lg bg-obsidian-root border border-obsidian-border space-y-2.5"
            >
              <div className="flex items-center justify-between gap-2 text-[11px] font-mono">
                <span className="text-tactical-cyan truncate" title={entry.file_url}>
                  {entry.file_url.split("/").pop()}
                </span>
                <span className="text-slate-500 shrink-0">{entry.harvested_at}</span>
              </div>

              <div className="space-y-1">
                <div className="text-[10px] font-mono uppercase text-slate-500">
                  {t("mission.oxburpJsColRoutes")}
                </div>
                <div className="flex flex-wrap gap-1">
                  {entry.discovered_routes.map((rt) => (
                    <span
                      key={rt}
                      className="px-1.5 py-0.5 rounded bg-obsidian-card border border-obsidian-border font-mono text-[11px] text-slate-200"
                    >
                      {rt}
                    </span>
                  ))}
                </div>
              </div>

              <div className="space-y-1">
                <div className="text-[10px] font-mono uppercase text-slate-500">
                  {t("mission.oxburpJsColSecrets")}
                </div>
                <div className="flex flex-wrap gap-1">
                  {entry.hints.map((hint) => (
                    <span
                      key={hint}
                      className="px-1.5 py-0.5 rounded bg-tactical-amber/12 border border-tactical-amber/35 font-mono text-[11px] text-tactical-amber"
                    >
                      {hint}
                    </span>
                  ))}
                </div>
              </div>
            </div>
          ))
          )}
        </div>
      </div>
    </div>
  );
}
