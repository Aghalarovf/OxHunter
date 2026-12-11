"use client";

import React, { useEffect, useMemo, useState } from "react";
import { useRouter } from "next/navigation";
import {
  Activity,
  CornerDownLeft,
  Globe,
  KeyRound,
  LayoutDashboard,
  PlusCircle,
  Search,
  ShieldCheck,
  X,
} from "lucide-react";
import { useI18n } from "@/lib/i18n";
import type { EngagementSummary } from "@/lib/types";

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  engagements?: EngagementSummary[];
  activeEngagementId?: string;
}

interface PaletteItem {
  id: string;
  group: "navigation" | "engagements" | "actions";
  label: string;
  sublabel?: string;
  href: string;
  icon: React.ReactNode;
}

export function CommandPalette({
  open,
  onClose,
  engagements = [],
  activeEngagementId,
}: CommandPaletteProps) {
  const router = useRouter();
  const { t } = useI18n();
  const [query, setQuery] = useState("");
  const [selectedIndex, setSelectedIndex] = useState(0);

  const items = useMemo<PaletteItem[]>(() => {
    const primaryEngId = activeEngagementId || engagements[0]?.id;
    const navItems: PaletteItem[] = [
      {
        id: "nav-dashboard",
        group: "navigation",
        label: t("nav.commandCenter"),
        sublabel: "/",
        href: "/",
        icon: <LayoutDashboard className="h-4 w-4 text-tactical-cyan" />,
      },
      {
        id: "nav-new",
        group: "navigation",
        label: t("commandPalette.actionNewHunt"),
        sublabel: "/engagements/new",
        href: "/engagements/new",
        icon: <PlusCircle className="h-4 w-4 text-tactical-emerald" />,
      },
      ...(primaryEngId
        ? [
            {
              id: "nav-mission",
              group: "navigation" as const,
              label: t("commandPalette.actionInspectMission"),
              sublabel: `/engagements/${primaryEngId}`,
              href: `/engagements/${primaryEngId}`,
              icon: <Activity className="h-4 w-4 text-tactical-indigo" />,
            },
            {
              id: "nav-findings",
              group: "navigation" as const,
              label: t("commandPalette.actionViewFindings"),
              sublabel: `/engagements/${primaryEngId}/findings`,
              href: `/engagements/${primaryEngId}/findings`,
              icon: <ShieldCheck className="h-4 w-4 text-tactical-emerald" />,
            },
          ]
        : []),
      {
        id: "nav-vault",
        group: "actions",
        label: t("commandPalette.actionOpenVault"),
        sublabel: "/settings",
        href: "/settings",
        icon: <KeyRound className="h-4 w-4 text-tactical-amber" />,
      },
      {
        id: "nav-lang",
        group: "actions",
        label: t("commandPalette.actionSwitchLanguage"),
        sublabel: "/settings#language",
        href: "/settings#language",
        icon: <Globe className="h-4 w-4 text-tactical-cyan" />,
      },
    ];

    const engagementItems: PaletteItem[] = engagements.map((eng) => ({
      id: `eng-${eng.id}`,
      group: "engagements",
      label: eng.name,
      sublabel: eng.target_root,
      href: `/engagements/${eng.id}`,
      icon: <Activity className="h-4 w-4 text-tactical-cyan" />,
    }));

    return [...navItems, ...engagementItems];
  }, [t, engagements, activeEngagementId]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return items;
    return items.filter(
      (item) =>
        item.label.toLowerCase().includes(q) ||
        (item.sublabel && item.sublabel.toLowerCase().includes(q))
    );
  }, [items, query]);

  useEffect(() => {
    setSelectedIndex(0);
  }, [query, open]);

  useEffect(() => {
    if (!open) return;
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
      } else if (e.key === "ArrowDown") {
        e.preventDefault();
        setSelectedIndex((prev) => (filtered.length ? (prev + 1) % filtered.length : 0));
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        setSelectedIndex((prev) =>
          filtered.length ? (prev - 1 + filtered.length) % filtered.length : 0
        );
      } else if (e.key === "Enter" && filtered[selectedIndex]) {
        e.preventDefault();
        router.push(filtered[selectedIndex].href);
        onClose();
      }
    };
    window.addEventListener("keydown", handleKey);
    return () => window.removeEventListener("keydown", handleKey);
  }, [open, filtered, selectedIndex, router, onClose]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-black/75 backdrop-blur-sm pt-[12vh] px-4"
      onClick={onClose}
    >
      <div
        className="w-full max-w-xl rounded-xl tactical-elevated overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-3 px-4 py-3.5 border-b border-obsidian-border">
          <Search className="h-4 w-4 text-tactical-cyan shrink-0" />
          <input
            autoFocus
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t("commandPalette.placeholder")}
            className="w-full bg-transparent text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none"
          />
          <button
            type="button"
            onClick={onClose}
            aria-label={t("common.close")}
            className="p-1 rounded hover:bg-obsidian-card text-slate-400 hover:text-slate-100"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="max-h-80 overflow-y-auto p-2 space-y-1">
          {filtered.length === 0 ? (
            <div className="py-10 text-center text-sm text-slate-500">
              {t("commandPalette.empty")}
            </div>
          ) : (
            filtered.map((item, idx) => (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  router.push(item.href);
                  onClose();
                }}
                onMouseEnter={() => setSelectedIndex(idx)}
                className={`w-full flex items-center justify-between gap-3 px-3 py-2.5 rounded-lg text-left transition-colors ${
                  idx === selectedIndex
                    ? "bg-tactical-cyan/15 border border-tactical-cyan/40 text-white"
                    : "border border-transparent text-slate-300 hover:bg-obsidian-card"
                }`}
              >
                <div className="flex items-center gap-3 min-w-0">
                  {item.icon}
                  <div className="min-w-0">
                    <div className="text-sm font-medium truncate">{item.label}</div>
                    {item.sublabel && (
                      <div className="text-xs font-mono text-slate-500 truncate">
                        {item.sublabel}
                      </div>
                    )}
                  </div>
                </div>
                {idx === selectedIndex && (
                  <CornerDownLeft className="h-3.5 w-3.5 text-tactical-cyan shrink-0" />
                )}
              </button>
            ))
          )}
        </div>

        <div className="flex items-center justify-between px-4 py-2 border-t border-obsidian-border bg-obsidian-root/70 text-[11px] font-mono text-slate-500">
          <span>↑↓ {t("commandPalette.hintNavigate")}</span>
          <span>↵ {t("commandPalette.hintSelect")}</span>
          <span>ESC {t("commandPalette.hintClose")}</span>
        </div>
      </div>
    </div>
  );
}
