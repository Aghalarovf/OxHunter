"use client";

import React, { useEffect, useState } from "react";
import {
  Globe,
  RefreshCw,
  Maximize2,
  X,
  Radio,
  History,
  Loader2,
  ExternalLink,
  AlertTriangle,
} from "lucide-react";
import {
  fetchBrowserFrameBlobUrl,
  navigateLiveBrowser,
  type BrowserFrame,
} from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import { cn } from "@/lib/utils";

interface LiveBrowserPanelProps {
  engagementId: string;
  defaultUrl?: string;
  frames: BrowserFrame[];
  onFrameCaptured: (frame: BrowserFrame) => void;
  compact?: boolean;
}

export function LiveBrowserPanel({
  engagementId,
  defaultUrl = "",
  frames,
  onFrameCaptured,
  compact = false,
}: LiveBrowserPanelProps) {
  const { t } = useI18n();
  const [followLive, setFollowLive] = useState(true);
  const [selectedFrameId, setSelectedFrameId] = useState<string | null>(null);
  const [urlInput, setUrlInput] = useState(defaultUrl);
  const [navigating, setNavigating] = useState(false);
  const [navError, setNavError] = useState<string | null>(null);
  const [imageSrc, setImageSrc] = useState<string | null>(null);
  const [imageLoading, setImageLoading] = useState(false);
  const [expanded, setExpanded] = useState(false);

  const activeFrame: BrowserFrame | null =
    followLive || !selectedFrameId
      ? frames[0] ?? null
      : frames.find((f) => f.frame_id === selectedFrameId) ?? frames[0] ?? null;

  useEffect(() => {
    if (activeFrame?.url) {
      setUrlInput(activeFrame.url);
    } else if (defaultUrl && !urlInput) {
      setUrlInput(defaultUrl);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeFrame?.frame_id, defaultUrl]);

  useEffect(() => {
    let revoked = false;
    let objectUrl: string | null = null;

    if (!activeFrame) {
      setImageSrc(null);
      return;
    }

    setImageLoading(true);
    fetchBrowserFrameBlobUrl(engagementId, activeFrame.frame_id)
      .then((url) => {
        if (revoked) {
          URL.revokeObjectURL(url);
          return;
        }
        objectUrl = url;
        setImageSrc(url);
      })
      .catch(() => {
        if (!revoked) setImageSrc(null);
      })
      .finally(() => {
        if (!revoked) setImageLoading(false);
      });

    return () => {
      revoked = true;
      if (objectUrl) URL.revokeObjectURL(objectUrl);
    };
  }, [engagementId, activeFrame?.frame_id]);

  async function handleNavigate(e: React.FormEvent) {
    e.preventDefault();
    const trimmed = urlInput.trim();
    if (!trimmed) return;
    setNavigating(true);
    setNavError(null);
    try {
      const frame = await navigateLiveBrowser(engagementId, trimmed);
      setFollowLive(true);
      setSelectedFrameId(frame.frame_id);
      onFrameCaptured(frame);
    } catch (err) {
      setNavError(err instanceof Error ? err.message : String(err));
    } finally {
      setNavigating(false);
    }
  }

  function formatFrameTime(ts: string): string {
    if (!ts) return "";
    return ts.length >= 19 ? ts.slice(11, 19) : ts;
  }

  function shortPath(rawUrl: string): string {
    try {
      const u = new URL(rawUrl);
      const p = `${u.pathname}${u.search}`;
      return p.length > 26 ? `${p.slice(0, 26)}…` : p || "/";
    } catch {
      return rawUrl.slice(0, 26);
    }
  }

  return (
    <>
      <div className="flex flex-col bg-[#070A11] border-b border-obsidian-border">
        {/* Browser Chrome & Interactive Address Bar */}
        <form
          onSubmit={handleNavigate}
          className="px-3 py-2 border-b border-obsidian-border bg-[#0B101B] flex flex-wrap items-center gap-2"
        >
          <div className="flex items-center gap-1.5 shrink-0">
            <span className="h-2.5 w-2.5 rounded-full bg-rose-500/75" />
            <span className="h-2.5 w-2.5 rounded-full bg-amber-400/75" />
            <span className="h-2.5 w-2.5 rounded-full bg-emerald-400/75" />
          </div>

          <button
            type="button"
            onClick={() => {
              setFollowLive((prev) => !prev);
              if (!followLive && frames[0]) setSelectedFrameId(frames[0].frame_id);
            }}
            className={cn(
              "inline-flex items-center gap-1 px-2 py-0.5 rounded border font-mono text-[10px] font-semibold shrink-0 transition-colors",
              followLive
                ? "bg-tactical-emerald/15 text-tactical-emerald border-tactical-emerald/45"
                : "bg-tactical-amber/15 text-tactical-amber border-tactical-amber/45"
            )}
          >
            {followLive ? (
              <Radio className="h-2.5 w-2.5 animate-pulse" />
            ) : (
              <History className="h-2.5 w-2.5" />
            )}
            <span>
              {followLive ? t("mission.liveBrowserFollowLive") : t("mission.liveBrowserPaused")}
            </span>
          </button>

          <div className="flex-1 min-w-[160px] flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-obsidian-root border border-obsidian-border focus-within:border-tactical-cyan">
            <Globe className="h-3.5 w-3.5 text-slate-500 shrink-0" />
            <input
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder={t("mission.liveBrowserUrlPlaceholder")}
              className="flex-1 bg-transparent font-mono text-[11px] text-slate-200 placeholder:text-slate-600 focus:outline-none"
            />
            {activeFrame && typeof activeFrame.status_code === "number" && activeFrame.status_code > 0 && (
              <span
                className={cn(
                  "px-1.5 py-0.5 rounded font-mono text-[10px] font-semibold shrink-0",
                  activeFrame.status_code < 400
                    ? "bg-tactical-emerald/15 text-tactical-emerald"
                    : "bg-tactical-crimson/15 text-tactical-crimson"
                )}
              >
                {activeFrame.status_code}
              </span>
            )}
          </div>

          <button
            type="submit"
            disabled={navigating || !urlInput.trim()}
            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-tactical-cyan/20 hover:bg-tactical-cyan/30 border border-tactical-cyan/45 text-tactical-cyan font-mono text-[11px] font-semibold disabled:opacity-45 transition-colors shrink-0"
          >
            {navigating ? (
              <Loader2 className="h-3 w-3 animate-spin" />
            ) : (
              <RefreshCw className="h-3 w-3" />
            )}
            <span>{navigating ? t("mission.liveBrowserNavigating") : t("mission.liveBrowserGo")}</span>
          </button>

          {activeFrame && imageSrc && (
            <button
              type="button"
              onClick={() => setExpanded(true)}
              title={t("mission.liveBrowserExpand")}
              className="p-1.5 rounded-md bg-obsidian-root hover:bg-obsidian-elevated border border-obsidian-border text-slate-400 hover:text-white transition-colors shrink-0"
            >
              <Maximize2 className="h-3.5 w-3.5" />
            </button>
          )}
        </form>

        {navError && (
          <div className="px-3 py-1.5 bg-tactical-crimson/15 border-b border-tactical-crimson/40 text-[11px] font-mono text-rose-200 flex items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 truncate">
              <AlertTriangle className="h-3.5 w-3.5 text-tactical-crimson shrink-0" />
              <span className="truncate">{navError}</span>
            </div>
            <button type="button" onClick={() => setNavError(null)} className="text-slate-400 hover:text-white">
              ×
            </button>
          </div>
        )}

        {/* Viewport Canvas */}
        <div
          className={cn(
            "relative w-full bg-[#05070D] flex items-center justify-center overflow-hidden",
            compact ? "h-[240px]" : "h-[430px]"
          )}
        >
          {activeFrame && imageSrc ? (
            // eslint-disable-next-line @next/next/no-img-element
            <img
              src={imageSrc}
              alt={activeFrame.title || activeFrame.url}
              onClick={() => setExpanded(true)}
              className="w-full h-full object-contain cursor-zoom-in select-none"
            />
          ) : (
            <div className="px-6 text-center space-y-2">
              {navigating || imageLoading ? (
                <Loader2 className="h-6 w-6 text-tactical-cyan animate-spin mx-auto" />
              ) : (
                <Globe className="h-7 w-7 text-slate-600 mx-auto" />
              )}
              <p className="font-mono text-xs text-slate-500 max-w-md">
                {t("mission.liveBrowserEmpty")}
              </p>
            </div>
          )}

          {/* Overlay worker & action badge */}
          {activeFrame && (
            <div className="absolute bottom-2 left-2 right-2 flex flex-wrap items-center justify-between gap-2 pointer-events-none">
              <div className="px-2.5 py-1 rounded-md bg-black/80 backdrop-blur-sm border border-white/10 font-mono text-[10px] text-slate-200 flex items-center gap-2 max-w-[75%]">
                <span className="text-tactical-cyan font-semibold shrink-0">
                  {activeFrame.worker_name}
                </span>
                <span className="text-slate-400 truncate">{activeFrame.action}</span>
              </div>
              <div className="px-2 py-1 rounded-md bg-black/80 backdrop-blur-sm border border-white/10 font-mono text-[10px] text-slate-300 flex items-center gap-2">
                {typeof activeFrame.forms_count === "number" && activeFrame.forms_count > 0 && (
                  <span>{t("mission.liveBrowserFormsBadge", { count: activeFrame.forms_count })}</span>
                )}
                {typeof activeFrame.xhr_count === "number" && activeFrame.xhr_count > 0 && (
                  <span>{t("mission.liveBrowserXhrBadge", { count: activeFrame.xhr_count })}</span>
                )}
                <span className="text-slate-500">{formatFrameTime(activeFrame.timestamp)}</span>
              </div>
            </div>
          )}
        </div>

        {/* Frame History Filmstrip */}
        {frames.length > 0 && (
          <div className="px-3 py-2 border-t border-obsidian-border bg-[#0A0F1A] flex items-center gap-2 overflow-x-auto">
            <span className="font-mono text-[10px] text-slate-500 shrink-0">
              {t("mission.liveBrowserFramesCount", { count: frames.length })}
            </span>
            <div className="flex items-center gap-1.5">
              {frames.map((f, idx) => {
                const isSelected = activeFrame?.frame_id === f.frame_id;
                return (
                  <button
                    key={f.frame_id}
                    type="button"
                    onClick={() => {
                      setSelectedFrameId(f.frame_id);
                      setFollowLive(idx === 0);
                    }}
                    className={cn(
                      "px-2 py-1 rounded border font-mono text-[10px] whitespace-nowrap transition-colors",
                      isSelected
                        ? "bg-tactical-cyan/20 text-tactical-cyan border-tactical-cyan/60 font-semibold"
                        : "bg-obsidian-root text-slate-400 border-obsidian-border hover:text-slate-200"
                    )}
                    title={`${f.worker_name}: ${f.action} (${f.url})`}
                  >
                    <span className="text-slate-500 mr-1">{formatFrameTime(f.timestamp)}</span>
                    <span>{shortPath(f.url)}</span>
                  </button>
                );
              })}
            </div>
          </div>
        )}
      </div>

      {/* Fullscreen Lightbox Modal */}
      {expanded && activeFrame && imageSrc && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/90 backdrop-blur-sm p-4"
          onClick={() => setExpanded(false)}
        >
          <div
            className="w-full max-w-6xl rounded-xl border border-obsidian-borderStrong bg-[#080C14] overflow-hidden shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="px-4 py-2.5 border-b border-obsidian-border flex items-center justify-between gap-3 font-mono text-xs">
              <div className="flex items-center gap-2 truncate">
                <span className="px-2 py-0.5 rounded bg-tactical-cyan/15 text-tactical-cyan font-semibold">
                  {activeFrame.worker_name}
                </span>
                <span className="text-slate-200 truncate">{activeFrame.url}</span>
                <a
                  href={activeFrame.url}
                  target="_blank"
                  rel="noreferrer"
                  className="text-slate-400 hover:text-tactical-cyan shrink-0"
                >
                  <ExternalLink className="h-3.5 w-3.5" />
                </a>
              </div>
              <button
                type="button"
                onClick={() => setExpanded(false)}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-obsidian-card hover:bg-obsidian-elevated border border-obsidian-border text-slate-300 hover:text-white"
              >
                <X className="h-3.5 w-3.5" />
                <span>{t("mission.liveBrowserClose")}</span>
              </button>
            </div>
            <div className="p-2 bg-black flex items-center justify-center max-h-[82vh] overflow-auto">
              {/* eslint-disable-next-line @next/next/no-img-element */}
              <img
                src={imageSrc}
                alt={activeFrame.title || activeFrame.url}
                className="max-w-full max-h-[78vh] object-contain"
              />
            </div>
          </div>
        </div>
      )}
    </>
  );
}
