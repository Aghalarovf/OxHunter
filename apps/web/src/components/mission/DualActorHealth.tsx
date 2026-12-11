"use client";

import React, { useEffect, useState } from "react";
import { CheckCircle2, KeyRound, RefreshCw, ShieldCheck, Wifi } from "lucide-react";
import { useI18n } from "@/lib/i18n";
import { getResolvedApiBaseUrl, loadRuntimeConfig } from "@/lib/api";
import type { ActorSessionHealth } from "@/lib/types";

export function DualActorHealth({
  sessions,
  onRefresh,
}: {
  sessions: ActorSessionHealth[];
  onRefresh?: () => Promise<void> | void;
}) {
  const { t } = useI18n();
  const [pinging, setPinging] = useState(false);
  const [syncEndpointBase, setSyncEndpointBase] = useState<string>(() => getResolvedApiBaseUrl());

  useEffect(() => {
    let active = true;
    loadRuntimeConfig().then((cfg) => {
      if (active) setSyncEndpointBase(cfg.apiUrl);
    });
    return () => {
      active = false;
    };
  }, []);

  const handlePing = async () => {
    setPinging(true);
    try {
      await onRefresh?.();
    } finally {
      setPinging(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="p-4 rounded-xl tactical-card flex flex-wrap items-center justify-between gap-4">
        <div>
          <h3 className="font-display text-base font-semibold text-white">
            {t("mission.sessionsTitle")}
          </h3>
          <p className="text-xs text-slate-400">{t("mission.sessionsSubtitle")}</p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="px-3 py-1.5 rounded-lg bg-obsidian-root border border-obsidian-border font-mono text-xs text-tactical-cyan">
            {t("mission.sessionEndpointLabel")}: {syncEndpointBase}/sessions/sync
          </div>
          <button
            type="button"
            onClick={handlePing}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-obsidian-elevated hover:bg-obsidian-border border border-obsidian-borderStrong text-xs font-mono text-white"
          >
            <RefreshCw className={`h-3.5 w-3.5 text-tactical-cyan ${pinging ? "animate-spin" : ""}`} />
            <span>{t("mission.sessionPingButton")}</span>
          </button>
        </div>
      </div>

      {sessions.length === 0 ? (
        <div className="p-10 rounded-xl tactical-card text-center space-y-1.5">
          <div className="font-display text-sm font-semibold text-white">
            {t("mission.sessionsEmptyTitle")}
          </div>
          <p className="text-xs text-slate-400 max-w-lg mx-auto">
            {t("mission.sessionsEmptyDesc")}
          </p>
        </div>
      ) : (
      <div className="grid md:grid-cols-2 gap-4">
        {sessions.map((s) => {
          const ttlPercent = Math.min(
            100,
            Math.round((s.jwt_ttl_seconds / Math.max(1, s.jwt_max_ttl_seconds)) * 100)
          );
          const ttlMinutes = Math.floor(s.jwt_ttl_seconds / 60);

          return (
            <div key={s.actor_key} className="p-5 rounded-xl tactical-card space-y-4">
              <div className="flex items-start justify-between gap-3">
                <div>
                  <div className="font-display text-base font-semibold text-white">
                    {s.actor_key === "actor_a"
                      ? t("mission.sessionActorA")
                      : t("mission.sessionActorB")}
                  </div>
                  <div className="font-mono text-xs text-tactical-cyan mt-0.5">{s.email}</div>
                </div>

                <span
                  className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border text-[11px] font-mono ${
                    s.sync_status === "online"
                      ? "bg-tactical-emerald/15 border-tactical-emerald/40 text-tactical-emerald"
                      : s.sync_status === "degraded"
                      ? "bg-tactical-amber/15 border-tactical-amber/40 text-tactical-amber"
                      : "bg-tactical-crimson/15 border-tactical-crimson/40 text-tactical-crimson"
                  }`}
                >
                  <Wifi className="h-3 w-3" />
                  <span>
                    {s.sync_status === "online"
                      ? t("common.online")
                      : s.sync_status === "degraded"
                      ? t("common.degraded")
                      : t("common.offline")}
                  </span>
                </span>
              </div>

              <div className="space-y-1.5">
                <div className="flex items-center justify-between text-xs font-mono">
                  <span className="text-slate-400">{t("mission.sessionJwtTtl")}</span>
                  <span className="text-slate-200">
                    {ttlMinutes}m ({ttlPercent}%)
                  </span>
                </div>
                <div className="h-2 rounded-full bg-obsidian-root overflow-hidden border border-obsidian-border">
                  <div
                    className="h-full rounded-full bg-tactical-emerald transition-all"
                    style={{ width: `${ttlPercent}%` }}
                  />
                </div>
              </div>

              <div className="grid grid-cols-2 gap-3 text-xs font-mono">
                <div className="p-3 rounded-lg bg-obsidian-root border border-obsidian-border">
                  <div className="text-[10px] uppercase text-slate-500">
                    {t("mission.sessionCsrfStatus")}
                  </div>
                  <div className="mt-1 flex items-center gap-1.5 text-tactical-emerald">
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    <span>{s.csrf_header}</span>
                  </div>
                </div>

                <div className="p-3 rounded-lg bg-obsidian-root border border-obsidian-border">
                  <div className="text-[10px] uppercase text-slate-500">
                    {t("mission.sessionKeepAlive")}
                  </div>
                  <div className="mt-1 text-slate-200">
                    {s.last_keepalive || t("common.unknown")}
                  </div>
                </div>
              </div>

              {s.allowlisted && (
                <div className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded bg-tactical-violet/15 border border-tactical-violet/40 text-[11px] font-mono text-purple-200">
                  <ShieldCheck className="h-3.5 w-3.5" />
                  <span>{t("mission.sessionIdentityAllowlisted")}</span>
                </div>
              )}

              <div className="space-y-1.5 pt-2 border-t border-obsidian-border">
                <div className="flex items-center gap-1.5 text-[11px] font-mono text-slate-400">
                  <KeyRound className="h-3.5 w-3.5 text-tactical-cyan" />
                  <span>{t("mission.sessionHeadersCaptured")}</span>
                </div>
                <div className="space-y-1">
                  {s.captured_headers.map((hdr) => (
                    <div
                      key={hdr}
                      className="px-2.5 py-1 rounded bg-obsidian-root border border-obsidian-border font-mono text-[11px] text-slate-300"
                    >
                      {hdr}
                    </div>
                  ))}
                </div>
              </div>
            </div>
          );
        })}
      </div>
      )}
    </div>
  );
}
