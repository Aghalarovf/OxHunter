"use client";

import React from "react";
import { useI18n } from "@/lib/i18n";
import type { FindingVerdict, OrchestratorState, SeverityLevel } from "@/lib/types";
import { cn } from "@/lib/utils";

export function SeverityBadge({ severity }: { severity: SeverityLevel }) {
  const { tDynamic } = useI18n();
  const styles: Record<SeverityLevel, string> = {
    CRITICAL: "bg-tactical-crimson/15 text-tactical-crimson border-tactical-crimson/40",
    HIGH: "bg-tactical-amber/15 text-tactical-amber border-tactical-amber/40",
    MEDIUM: "bg-tactical-gold/15 text-tactical-gold border-tactical-gold/40",
    LOW: "bg-tactical-cyan/15 text-tactical-cyan border-tactical-cyan/40",
    INFO: "bg-slate-800/80 text-slate-300 border-slate-700",
  };
  return (
    <span
      className={cn(
        "inline-flex items-center px-2 py-0.5 text-[11px] font-mono font-semibold uppercase tracking-wider rounded border",
        styles[severity]
      )}
    >
      {tDynamic(`status.${severity}`)}
    </span>
  );
}

export function PhaseBadge({ state }: { state: OrchestratorState }) {
  const { tDynamic } = useI18n();
  let tone = "bg-tactical-cyan/10 text-tactical-cyan border-tactical-cyan/35";
  if (state === "KILLED" || state === "FAILED") {
    tone = "bg-tactical-crimson/15 text-tactical-crimson border-tactical-crimson/45";
  } else if (state === "PAUSED") {
    tone = "bg-tactical-amber/15 text-tactical-amber border-tactical-amber/40";
  } else if (state === "COMPLETED") {
    tone = "bg-tactical-emerald/15 text-tactical-emerald border-tactical-emerald/40";
  } else if (state.startsWith("STEP2_")) {
    tone = "bg-tactical-indigo/15 text-indigo-300 border-tactical-indigo/45";
  }

  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 px-2.5 py-0.5 text-[11px] font-mono font-medium rounded border",
        tone
      )}
    >
      <span
        className={cn(
          "h-1.5 w-1.5 rounded-full",
          state === "KILLED" || state === "FAILED"
            ? "bg-tactical-crimson"
            : state === "PAUSED"
            ? "bg-tactical-amber"
            : state === "COMPLETED"
            ? "bg-tactical-emerald"
            : "bg-tactical-cyan animate-pulse"
        )}
      />
      {tDynamic(`status.${state}`)}
    </span>
  );
}

export function VerdictBadge({ verdict }: { verdict: FindingVerdict }) {
  const { tDynamic } = useI18n();
  const map: Record<FindingVerdict, string> = {
    SURVIVES: "bg-tactical-emerald/15 text-tactical-emerald border-tactical-emerald/40",
    REJECTED: "bg-tactical-crimson/15 text-tactical-crimson border-tactical-crimson/40",
    HYPOTHESIS: "bg-tactical-amber/15 text-tactical-amber border-tactical-amber/40",
    PENDING_REPLAY: "bg-tactical-indigo/15 text-indigo-300 border-tactical-indigo/40",
  };
  return (
    <span
      className={cn(
        "inline-flex items-center px-2 py-0.5 text-[11px] font-mono font-semibold uppercase tracking-wider rounded border",
        map[verdict]
      )}
    >
      {tDynamic(`status.${verdict}`)}
    </span>
  );
}
