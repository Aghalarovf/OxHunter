"use client";

import React, { useState } from "react";
import { useRouter } from "next/navigation";
import {
  ArrowRight,
  Fingerprint,
  Globe,
  Lock,
  Radar,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import { useI18n } from "@/lib/i18n";
import { ApiError, loginOperator, registerOperator } from "@/lib/api";
import { BrandMark } from "@/components/BrandMark";

export default function LoginPage() {
  const router = useRouter();
  const { t, locale, setLocale, availableLocales } = useI18n();
  const [mode, setMode] = useState<"signin" | "signup">("signin");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [fullName, setFullName] = useState("");
  const [orgName, setOrgName] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!email.trim() || !password.trim()) {
      setError(t("auth.errorRequiredFields"));
      return;
    }
    setLoading(true);
    try {
      if (mode === "signin") {
        await loginOperator(email.trim(), password);
      } else {
        await registerOperator({
          email: email.trim(),
          password,
          full_name: fullName.trim() || email.split("@")[0],
          organization_name: orgName.trim() || "",
        });
      }
      router.push("/");
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.unreachable) {
          setError(t("auth.errorApiUnreachable"));
        } else if (err.status === 401) {
          setError(err.detail || t("auth.errorInvalidCredentials"));
        } else {
          setError(err.detail || t("auth.errorInvalidCredentials"));
        }
      } else {
        setError(t("auth.errorInvalidCredentials"));
      }
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen grid lg:grid-cols-12 bg-obsidian-root text-slate-100">
      {/* Left Tactical Radar & Telemetry Panel */}
      <section className="relative lg:col-span-7 flex flex-col justify-between p-8 lg:p-14 border-b lg:border-b-0 lg:border-r border-obsidian-border tactical-grid overflow-hidden">
        <div
          className="pointer-events-none absolute -top-24 -left-24 h-96 w-96 rounded-full opacity-20 blur-3xl"
          style={{ background: "radial-gradient(circle, #06B6D4 0%, transparent 70%)" }}
        />
        <div
          className="pointer-events-none absolute -bottom-24 right-0 h-96 w-96 rounded-full opacity-15 blur-3xl"
          style={{ background: "radial-gradient(circle, #6366F1 0%, transparent 70%)" }}
        />

        <div className="relative z-10 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <BrandMark size={40} />
            <div>
              <div className="flex items-center gap-2">
                <span className="font-display text-xl font-bold tracking-tight text-white">
                  {t("app.brandName")}
                </span>
                <span className="px-2 py-0.5 text-[10px] font-mono rounded bg-tactical-cyan/15 text-tactical-cyan border border-tactical-cyan/35">
                  {t("app.versionBadge")}
                </span>
              </div>
              <p className="text-xs font-mono text-slate-400">{t("app.brandEngine")}</p>
            </div>
          </div>

          <label className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-obsidian-card/90 border border-obsidian-border text-xs text-slate-300">
            <Globe className="h-3.5 w-3.5 text-tactical-cyan" />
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

        {/* Center Hero + Animated Tactical Radar */}
        <div className="relative z-10 my-10 grid xl:grid-cols-12 gap-8 items-center">
          <div className="xl:col-span-7 space-y-5">
            <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-tactical-cyan/10 border border-tactical-cyan/30 text-[11px] font-mono tracking-wider text-tactical-cyan">
              <Terminal className="h-3.5 w-3.5" />
              <span>{t("auth.radarBadge")}</span>
            </div>
            <h1 className="font-display text-3xl sm:text-4xl font-bold tracking-tight text-white leading-tight">
              {t("auth.heroTitle")}
            </h1>
            <p className="text-sm sm:text-base text-slate-400 leading-relaxed max-w-xl">
              {t("auth.heroSubtitle")}
            </p>
          </div>

          {/* Animated SVG Attack Surface Radar */}
          <div className="xl:col-span-5 flex justify-center">
            <div className="relative w-64 h-64 rounded-full border border-obsidian-border bg-obsidian-card/85 flex items-center justify-center shadow-tactical">
              <svg viewBox="0 0 240 240" className="w-full h-full" aria-hidden="true">
                <circle cx="120" cy="120" r="102" fill="none" stroke="#1C2536" strokeWidth="1" />
                <circle
                  cx="120"
                  cy="120"
                  r="70"
                  fill="none"
                  stroke="#1C2536"
                  strokeDasharray="4 4"
                  strokeWidth="1"
                />
                <circle cx="120" cy="120" r="38" fill="none" stroke="#1C2536" strokeWidth="1" />
                <line x1="120" y1="12" x2="120" y2="228" stroke="#1C2536" strokeWidth="1" />
                <line x1="12" y1="120" x2="228" y2="120" stroke="#1C2536" strokeWidth="1" />
                <g
                  className="origin-center animate-radar-sweep"
                  style={{ transformOrigin: "120px 120px" }}
                >
                  <path
                    d="M120 120 L120 18 A102 102 0 0 1 196 52 Z"
                    fill="url(#radarGrad)"
                    opacity="0.45"
                  />
                  <line x1="120" y1="120" x2="120" y2="18" stroke="#06B6D4" strokeWidth="1.6" />
                </g>
                <defs>
                  <linearGradient id="radarGrad" x1="0%" y1="0%" x2="100%" y2="100%">
                    <stop offset="0%" stopColor="#06B6D4" stopOpacity="0.65" />
                    <stop offset="100%" stopColor="#06B6D4" stopOpacity="0" />
                  </linearGradient>
                </defs>
                <circle cx="162" cy="76" r="4" fill="#10B981" className="animate-pulse" />
                <circle cx="82" cy="92" r="3.5" fill="#06B6D4" />
                <circle cx="155" cy="160" r="4.5" fill="#F43F5E" className="animate-pulse" />
                <circle cx="94" cy="158" r="3.5" fill="#A855F7" />
                <circle cx="120" cy="120" r="4" fill="#06B6D4" />
              </svg>

              <div className="absolute -bottom-3 px-3 py-1 rounded-md bg-obsidian-elevated border border-obsidian-border text-[10px] font-mono text-tactical-cyan flex items-center gap-1.5">
                <Radar className="h-3 w-3" />
                <span>{t("auth.radarStatusLabel")}</span>
              </div>
            </div>
          </div>
        </div>

        {/* Bottom Hardened Telemetry Strip */}
        <div className="relative z-10 grid grid-cols-2 sm:grid-cols-4 gap-3 pt-4 border-t border-obsidian-border">
          <div className="p-3 rounded-lg bg-obsidian-card/90 border border-obsidian-border">
            <div className="text-[10px] font-mono uppercase text-slate-500">
              {t("auth.telemetryGuardrail")}
            </div>
            <div className="mt-1 text-xs font-mono font-semibold text-tactical-emerald">
              {t("auth.telemetryGuardrailValue")}
            </div>
          </div>
          <div className="p-3 rounded-lg bg-obsidian-card/90 border border-obsidian-border">
            <div className="text-[10px] font-mono uppercase text-slate-500">
              {t("auth.telemetryProxy")}
            </div>
            <div className="mt-1 text-xs font-mono font-semibold text-tactical-cyan">
              {t("auth.telemetryProxyValue")}
            </div>
          </div>
          <div className="p-3 rounded-lg bg-obsidian-card/90 border border-obsidian-border">
            <div className="text-[10px] font-mono uppercase text-slate-500">
              {t("auth.telemetryVault")}
            </div>
            <div className="mt-1 text-xs font-mono font-semibold text-indigo-300">
              {t("auth.telemetryVaultValue")}
            </div>
          </div>
          <div className="p-3 rounded-lg bg-obsidian-card/90 border border-obsidian-border">
            <div className="text-[10px] font-mono uppercase text-slate-500">
              {t("auth.telemetryEngine")}
            </div>
            <div className="mt-1 text-xs font-mono font-semibold text-slate-200">
              {t("auth.telemetryEngineValue")}
            </div>
          </div>
        </div>
      </section>

      {/* Right Frosted Obsidian Auth Card */}
      <section className="lg:col-span-5 flex items-center justify-center p-6 sm:p-10 bg-[#070A10]">
        <div className="w-full max-w-md space-y-6">
          <div className="p-7 rounded-2xl tactical-card backdrop-blur-md space-y-6">
            {/* Mode Switcher */}
            <div className="grid grid-cols-2 p-1 rounded-lg bg-obsidian-root border border-obsidian-border">
              <button
                type="button"
                onClick={() => {
                  setMode("signin");
                  setError(null);
                }}
                className={`py-2 text-xs font-semibold rounded-md transition-colors ${
                  mode === "signin"
                    ? "bg-obsidian-elevated text-white border border-obsidian-borderStrong"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                {t("auth.tabSignIn")}
              </button>
              <button
                type="button"
                onClick={() => {
                  setMode("signup");
                  setError(null);
                }}
                className={`py-2 text-xs font-semibold rounded-md transition-colors ${
                  mode === "signup"
                    ? "bg-obsidian-elevated text-white border border-obsidian-borderStrong"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                {t("auth.tabSignUp")}
              </button>
            </div>

            <div>
              <h2 className="font-display text-2xl font-bold text-white">
                {mode === "signin" ? t("auth.loginTitle") : t("auth.signupTitle")}
              </h2>
              <p className="mt-1 text-xs text-slate-400">
                {mode === "signin" ? t("auth.loginSubtitle") : t("auth.signupSubtitle")}
              </p>
            </div>

            <form onSubmit={handleSubmit} className="space-y-4">
              {mode === "signup" && (
                <div className="grid sm:grid-cols-2 gap-3">
                  <div className="space-y-1.5">
                    <label className="text-xs font-medium text-slate-300">
                      {t("auth.fullNameLabel")}
                    </label>
                    <input
                      type="text"
                      value={fullName}
                      onChange={(e) => setFullName(e.target.value)}
                      placeholder={t("auth.fullNamePlaceholder")}
                      className="w-full px-3 py-2.5 rounded-lg bg-obsidian-root border border-obsidian-border text-sm text-white placeholder:text-slate-600 focus:border-tactical-cyan focus:outline-none"
                    />
                  </div>
                  <div className="space-y-1.5">
                    <label className="text-xs font-medium text-slate-300">
                      {t("auth.orgNameLabel")}
                    </label>
                    <input
                      type="text"
                      value={orgName}
                      onChange={(e) => setOrgName(e.target.value)}
                      placeholder={t("auth.orgNamePlaceholder")}
                      className="w-full px-3 py-2.5 rounded-lg bg-obsidian-root border border-obsidian-border text-sm text-white placeholder:text-slate-600 focus:border-tactical-cyan focus:outline-none"
                    />
                  </div>
                </div>
              )}

              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-300">
                  {t("auth.emailLabel")}
                </label>
                <input
                  type="email"
                  autoComplete="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder={t("auth.emailPlaceholder")}
                  className="w-full px-3.5 py-2.5 rounded-lg bg-obsidian-root border border-obsidian-border text-sm font-mono text-white placeholder:text-slate-600 focus:border-tactical-cyan focus:outline-none"
                />
              </div>

              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-300">
                  {t("auth.passwordLabel")}
                </label>
                <input
                  type="password"
                  autoComplete={mode === "signin" ? "current-password" : "new-password"}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder={t("auth.passwordPlaceholder")}
                  className="w-full px-3.5 py-2.5 rounded-lg bg-obsidian-root border border-obsidian-border text-sm font-mono text-white placeholder:text-slate-600 focus:border-tactical-cyan focus:outline-none"
                />
              </div>

              {/* MFA-ready step-up indicator */}
              <div className="p-3 rounded-lg bg-obsidian-root/90 border border-obsidian-border flex items-start gap-3">
                <Fingerprint className="h-4 w-4 text-tactical-indigo shrink-0 mt-0.5" />
                <div>
                  <div className="text-xs font-medium text-slate-200">
                    {t("auth.mfaBadgeTitle")}
                  </div>
                  <div className="text-[11px] text-slate-500 mt-0.5">{t("auth.mfaBadgeDesc")}</div>
                </div>
              </div>

              {error && (
                <div className="p-3 rounded-lg bg-tactical-crimson/10 border border-tactical-crimson/40 text-xs text-tactical-crimson flex items-center gap-2">
                  <ShieldAlert className="h-4 w-4 shrink-0" />
                  <span>{error}</span>
                </div>
              )}

              <button
                type="submit"
                disabled={loading}
                className="w-full py-2.5 px-4 rounded-lg bg-tactical-cyan hover:bg-cyan-400 text-obsidian-root font-semibold text-sm flex items-center justify-center gap-2 transition-colors shadow-cyanGlow disabled:opacity-60"
              >
                <span>
                  {loading
                    ? t("auth.authenticating")
                    : mode === "signin"
                    ? t("auth.submitSignIn")
                    : t("auth.submitSignUp")}
                </span>
                <ArrowRight className="h-4 w-4" />
              </button>
            </form>
          </div>

          <div className="flex items-center justify-center gap-2 text-[11px] font-mono text-slate-500">
            <Lock className="h-3.5 w-3.5 text-tactical-emerald" />
            <span>{t("auth.encryptedSessionBadge")}</span>
            <ShieldCheck className="h-3.5 w-3.5 text-tactical-cyan" />
          </div>
        </div>
      </section>
    </div>
  );
}
