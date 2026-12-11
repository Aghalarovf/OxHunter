"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  Activity,
  AlertTriangle,
  Command,
  Globe,
  LayoutDashboard,
  LogOut,
  PlusCircle,
  Radio,
  RefreshCw,
  Settings,
  ShieldCheck,
} from "lucide-react";
import { useI18n } from "@/lib/i18n";
import {
  clearAuthSession,
  getStoredActiveEngagementId,
  getStoredToken,
  getStoredUser,
  setStoredActiveEngagementId,
} from "@/lib/api";
import type { AuthUser, EngagementSummary } from "@/lib/types";
import { BrandMark } from "./BrandMark";
import { CommandPalette } from "./CommandPalette";
import { cn } from "@/lib/utils";

interface AppShellProps {
  children: React.ReactNode;
  apiError?: string | null;
  onRetry?: () => void;
  activeEngagementId?: string;
  engagements?: EngagementSummary[];
}

export function AppShell({
  children,
  apiError = null,
  onRetry,
  activeEngagementId,
  engagements = [],
}: AppShellProps) {
  const pathname = usePathname();
  const router = useRouter();
  const { t, locale, setLocale, availableLocales } = useI18n();
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [user, setUser] = useState<AuthUser | null>(null);
  const [authReady, setAuthReady] = useState(false);
  const [storedEngId, setStoredEngId] = useState<string | null>(null);

  useEffect(() => {
    const token = getStoredToken();
    if (!token) {
      router.replace("/login");
      return;
    }
    setUser(getStoredUser());
    setStoredEngId(getStoredActiveEngagementId());
    setAuthReady(true);
  }, [router]);

  useEffect(() => {
    if (activeEngagementId) {
      setStoredActiveEngagementId(activeEngagementId);
      setStoredEngId(activeEngagementId);
    }
  }, [activeEngagementId]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((prev) => !prev);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const validStoredId =
    storedEngId && (engagements.length === 0 || engagements.some((e) => e.id === storedEngId))
      ? storedEngId
      : undefined;
  const primaryEngId = activeEngagementId || validStoredId || engagements[0]?.id;

  const navItems = [
    {
      href: "/",
      label: t("nav.commandCenter"),
      icon: LayoutDashboard,
      active: pathname === "/",
    },
    {
      href: "/engagements/new",
      label: t("nav.newEngagement"),
      icon: PlusCircle,
      active: pathname === "/engagements/new",
    },
    ...(primaryEngId
      ? [
          {
            href: `/engagements/${primaryEngId}`,
            label: t("nav.liveMission"),
            icon: Activity,
            active:
              pathname.startsWith("/engagements/") &&
              pathname !== "/engagements/new" &&
              !pathname.endsWith("/findings"),
          },
          {
            href: `/engagements/${primaryEngId}/findings`,
            label: t("nav.verifiedFindings"),
            icon: ShieldCheck,
            active: pathname.endsWith("/findings"),
          },
        ]
      : []),
    {
      href: "/settings",
      label: t("nav.settingsVault"),
      icon: Settings,
      active: pathname === "/settings",
    },
  ];

  const handleSignOut = () => {
    clearAuthSession();
    router.replace("/login");
  };

  if (!authReady) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-obsidian-root text-slate-400 font-mono text-xs">
        <span>{t("app.authChecking")}</span>
      </div>
    );
  }

  return (
    <div className="min-h-screen flex bg-obsidian-root text-slate-100">
      {/* Persistent Tactical Rail */}
      <aside className="hidden lg:flex w-64 shrink-0 flex-col border-r border-obsidian-border bg-[#080B12] sticky top-0 h-screen overflow-hidden">
        <div className="h-16 shrink-0 px-5 flex items-center gap-3 border-b border-obsidian-border">
          <BrandMark size={32} />
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <span className="font-display font-bold tracking-tight text-white text-base">
                {t("app.brandName")}
              </span>
              <span className="px-1.5 py-0.5 text-[10px] font-mono rounded bg-tactical-cyan/15 text-tactical-cyan border border-tactical-cyan/30">
                {t("app.versionBadge")}
              </span>
            </div>
            <p className="text-[11px] font-mono text-slate-500 truncate">
              {t("app.brandEngine")}
            </p>
          </div>
        </div>

        <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
          <div className="px-2.5 pb-2 text-[10px] font-mono uppercase tracking-widest text-slate-500">
            {t("nav.sectionOperations")}
          </div>
          {navItems.map((item) => {
            const Icon = item.icon;
            return (
              <Link
                key={item.href}
                href={item.href}
                className={cn(
                  "flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-colors border",
                  item.active
                    ? "bg-tactical-cyan/12 text-white border-tactical-cyan/35 shadow-cyanGlow"
                    : "text-slate-400 border-transparent hover:text-slate-100 hover:bg-obsidian-card"
                )}
              >
                <Icon
                  className={cn(
                    "h-4 w-4 shrink-0",
                    item.active ? "text-tactical-cyan" : "text-slate-500"
                  )}
                />
                <span className="truncate">{item.label}</span>
              </Link>
            );
          })}
        </nav>

        <div className="p-3 border-t border-obsidian-border space-y-2.5">
          <div className="px-3 py-2.5 rounded-lg bg-obsidian-card border border-obsidian-border">
            <div className="text-xs font-medium text-slate-200 truncate">
              {user?.full_name || t("nav.operatorRole")}
            </div>
            {user?.email && (
              <div className="text-[11px] font-mono text-slate-500 truncate">{user.email}</div>
            )}
          </div>
          <button
            type="button"
            onClick={handleSignOut}
            className="w-full flex items-center justify-center gap-2 px-3 py-2 rounded-lg text-xs font-medium text-slate-400 hover:text-tactical-crimson hover:bg-tactical-crimson/10 border border-obsidian-border transition-colors"
          >
            <LogOut className="h-3.5 w-3.5" />
            <span>{t("nav.signOut")}</span>
          </button>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-16 px-4 lg:px-6 border-b border-obsidian-border bg-[#080B12]/90 backdrop-blur-md sticky top-0 z-30 flex items-center justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0">
            <Link href="/" className="lg:hidden flex items-center gap-2">
              <BrandMark size={28} />
              <span className="font-display font-bold text-white">{t("app.brandName")}</span>
            </Link>

            <div
              className={cn(
                "inline-flex items-center gap-2 px-2.5 py-1 rounded-md border text-xs font-mono",
                apiError
                  ? "bg-tactical-crimson/15 text-tactical-crimson border-tactical-crimson/40"
                  : "bg-tactical-emerald/10 text-tactical-emerald border-tactical-emerald/35"
              )}
            >
              <Radio className={cn("h-3.5 w-3.5", !apiError && "animate-pulse")} />
              <span>{apiError ? t("app.apiOffline") : t("app.liveConnected")}</span>
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            <button
              type="button"
              onClick={() => setPaletteOpen(true)}
              className="inline-flex items-center gap-2 px-3 py-1.5 rounded-lg bg-obsidian-card hover:bg-obsidian-elevated border border-obsidian-border text-xs text-slate-300 transition-colors"
            >
              <Command className="h-3.5 w-3.5 text-tactical-cyan" />
              <span className="hidden sm:inline">{t("nav.commandPaletteButton")}</span>
              <kbd className="px-1.5 py-0.5 text-[10px] font-mono rounded bg-obsidian-root border border-obsidian-border text-slate-400">
                Ctrl+K
              </kbd>
            </button>

            <label className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-obsidian-card border border-obsidian-border text-xs text-slate-300">
              <Globe className="h-3.5 w-3.5 text-tactical-cyan" />
              <span className="sr-only">{t("nav.localeSelectorLabel")}</span>
              <select
                value={locale}
                onChange={(e) => setLocale(e.target.value)}
                aria-label={t("nav.localeSelectorLabel")}
                className="bg-transparent font-mono text-xs text-slate-200 focus:outline-none cursor-pointer"
              >
                {availableLocales.map((pack) => (
                  <option key={pack.code} value={pack.code} className="bg-obsidian-elevated">
                    {pack.nativeName} ({pack.fileName})
                  </option>
                ))}
              </select>
            </label>
          </div>
        </header>

        {apiError && (
          <div className="px-4 lg:px-6 py-2.5 bg-tactical-crimson/12 border-b border-tactical-crimson/40 text-xs text-rose-200 font-mono flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <AlertTriangle className="h-4 w-4 text-tactical-crimson shrink-0" />
              <span>{t("app.apiErrorBanner", { detail: apiError })}</span>
            </div>
            {onRetry && (
              <button
                type="button"
                onClick={onRetry}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded bg-tactical-crimson/20 hover:bg-tactical-crimson/35 border border-tactical-crimson/50 text-white text-xs"
              >
                <RefreshCw className="h-3 w-3" />
                <span>{t("app.retryConnection")}</span>
              </button>
            )}
          </div>
        )}

        <main className="flex-1 p-4 lg:p-6 max-w-[1600px] w-full mx-auto">{children}</main>
      </div>

      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        engagements={engagements}
        activeEngagementId={primaryEngId}
      />
    </div>
  );
}
