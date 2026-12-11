"use client";

import React, { useMemo, useState } from "react";
import { useI18n } from "@/lib/i18n";
import type { AuthMatrixRow, MatrixCellStatus } from "@/lib/types";
import { cn } from "@/lib/utils";

function MatrixCell({ status }: { status: MatrixCellStatus }) {
  const { t } = useI18n();
  const map: Record<MatrixCellStatus, { label: string; style: string }> = {
    allow: {
      label: t("mission.matrixCellAllow"),
      style: "bg-tactical-emerald/15 text-tactical-emerald border-tactical-emerald/35",
    },
    denied: {
      label: t("mission.matrixCellDenied"),
      style: "bg-slate-800/80 text-slate-300 border-slate-700",
    },
    leak: {
      label: t("mission.matrixCellLeak"),
      style: "bg-tactical-crimson/20 text-tactical-crimson border-tactical-crimson/50 font-bold",
    },
    stale: {
      label: t("mission.matrixCellStale"),
      style: "bg-tactical-amber/15 text-tactical-amber border-tactical-amber/40",
    },
    untested: {
      label: t("mission.matrixCellUntested"),
      style: "bg-obsidian-root text-slate-500 border-obsidian-border",
    },
  };
  const cfg = map[status];
  return (
    <span
      className={cn(
        "inline-flex items-center px-2 py-0.5 rounded border text-[11px] font-mono",
        cfg.style
      )}
    >
      {cfg.label}
    </span>
  );
}

export function CoverageAuthMatrix({ rows }: { rows: AuthMatrixRow[] }) {
  const { t } = useI18n();
  const [filter, setFilter] = useState<"all" | "anomalies" | "stale">("all");

  const filtered = useMemo(() => {
    if (filter === "anomalies") {
      return rows.filter(
        (r) => r.unauth === "leak" || r.actor_a === "leak" || r.actor_b === "leak"
      );
    }
    if (filter === "stale") {
      return rows.filter(
        (r) =>
          r.depth === "unknown" ||
          r.actor_b === "stale" ||
          r.actor_b === "untested" ||
          r.actor_a === "stale"
      );
    }
    return rows;
  }, [rows, filter]);

  return (
    <div className="rounded-xl tactical-card overflow-hidden">
      <div className="px-5 py-4 border-b border-obsidian-border flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="font-display text-base font-semibold text-white">
            {t("mission.matrixCoverageTitle")}
          </h3>
          <p className="text-xs text-slate-400">{t("mission.matrixCoverageSubtitle")}</p>
        </div>

        <div className="flex items-center gap-1.5 p-1 rounded-lg bg-obsidian-root border border-obsidian-border text-xs font-mono">
          {(
            [
              ["all", t("mission.matrixFilterAll")],
              ["anomalies", t("mission.matrixFilterAnomalies")],
              ["stale", t("mission.matrixFilterStale")],
            ] as const
          ).map(([val, label]) => (
            <button
              key={val}
              type="button"
              onClick={() => setFilter(val)}
              className={`px-2.5 py-1 rounded transition-colors ${
                filter === val
                  ? "bg-tactical-cyan/15 text-tactical-cyan"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {filtered.length === 0 ? (
        <div className="p-10 text-center space-y-1.5">
          <div className="font-display text-sm font-semibold text-white">
            {t("mission.matrixEmptyTitle")}
          </div>
          <p className="text-xs text-slate-400">{t("mission.matrixEmptyDesc")}</p>
        </div>
      ) : (
      <div className="overflow-x-auto">
        <table className="w-full text-left border-collapse">
          <thead>
            <tr className="border-b border-obsidian-border bg-obsidian-root/70 text-[11px] font-mono uppercase tracking-wider text-slate-500">
              <th className="py-3 px-4">{t("mission.matrixColEndpoint")}</th>
              <th className="py-3 px-4">{t("mission.matrixColSurface")}</th>
              <th className="py-3 px-4">{t("mission.matrixColUnauth")}</th>
              <th className="py-3 px-4">{t("mission.matrixColActorA")}</th>
              <th className="py-3 px-4">{t("mission.matrixColActorB")}</th>
              <th className="py-3 px-4">{t("mission.matrixColState")}</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-obsidian-border text-xs">
            {filtered.map((row) => (
              <tr key={row.id} className="hover:bg-obsidian-elevated/50">
                <td className="py-3 px-4 font-mono">
                  <span className="px-1.5 py-0.5 rounded bg-tactical-cyan/12 text-tactical-cyan mr-2">
                    {row.method}
                  </span>
                  <span className="text-slate-100">{row.endpoint}</span>
                  {row.note && (
                    <div className="mt-1 text-[11px] font-sans text-slate-400">{row.note}</div>
                  )}
                </td>
                <td className="py-3 px-4 text-slate-300">{row.surface}</td>
                <td className="py-3 px-4">
                  <MatrixCell status={row.unauth} />
                </td>
                <td className="py-3 px-4">
                  <MatrixCell status={row.actor_a} />
                </td>
                <td className="py-3 px-4">
                  <MatrixCell status={row.actor_b} />
                </td>
                <td className="py-3 px-4 font-mono uppercase text-[11px]">
                  <span
                    className={cn(
                      "px-2 py-0.5 rounded border",
                      row.depth === "deep"
                        ? "bg-tactical-cyan/15 text-tactical-cyan border-tactical-cyan/35"
                        : row.depth === "mapped"
                        ? "bg-tactical-indigo/15 text-indigo-300 border-tactical-indigo/35"
                        : "bg-tactical-amber/15 text-tactical-amber border-tactical-amber/35"
                    )}
                  >
                    {row.depth === "deep"
                      ? t("mission.coverageDeep")
                      : row.depth === "mapped"
                      ? t("mission.coverageMapped")
                      : t("mission.coverageUnknown")}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      )}
    </div>
  );
}
