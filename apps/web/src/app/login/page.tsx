"use client";

import React, { useState } from "react";
import { useRouter } from "next/navigation";
import {
  ArrowRight,
  Eye,
  EyeOff,
  Fingerprint,
  Globe,
  Lock,
  Mail,
  Radar,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import { useI18n } from "@/lib/i18n";
import { ApiError, loginOperator, registerOperator } from "@/lib/api";
import { BrandMark } from "@/components/BrandMark";
import { cn } from "@/lib/utils";

const RADAR_BLIPS = [
  { cx: 162, cy: 76, r: 4, color: "#10B981" },
  { cx: 82, cy: 92, r: 3.5, color: "#06B6D4" },
  { cx: 155, cy: 160, r: 4.5, color: "#F43F5E" },
  { cx: 94, cy: 158, r: 3.5, color: "#A855F7" },
];

export default function LoginPage() {
  const router = useRouter();
  const { t, locale, setLocale, availableLocales } = useI18n();
  const [mode, setMode] = useState<"signin" | "signup">("signin");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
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
      <section className="relative lg:col-span-7 flex flex-col justify-between p-8 lg:p-14 border-b lg:border-b-0 lg:border-r border-obsidian-border tactical-grid auth-noise overflow-hidden">
        <div
          className="pointer-events-none absolute -top-24 -left-24 h-96 w-96 rounded-full opacity-20 blur-3xl"
          style={{ background: "radial-gradient(circle, #06B6D4 0%, transparent 70%)" }}
        />
        <div
          className="pointer-events-none absolute -bottom-24 right-0 h-96 w-96 rounded-full opacity-15 blur-3xl"
          style={{ background: "radial-gradient(circle, #6366F1 0%, transparent 70%)" }}
        />
        <div
          className="pointer-events-none absolute top-1/3 right-1/4 h-72 w-72 rounded-full opacity-10 blur-3xl"
          style={{ background: "radial-gradient(circle, #A855F7 0%, transparent 70%)" }}
        />
        {/* Soft vignette so content stays legible over the grid/glow backdrop */}
        <div
          className="pointer-events-none absolute inset-0"
          style={{ background: "radial-gradient(120% 90% at 20% 10%, transparent 40%, #06080D 100%)" }}
        />

        <div className="relative z-10 flex items-center justify-between gap-4 animate-fade-up">
          <div className="flex items-center gap-3 group">
            <div className="transition-transform duration-300 group-hover:scale-105">
              <BrandMark size={40} />
            </div>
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

          <label className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-obsidian-card/90 border border-obsidian-border text-xs text-slate-300 transition-colors hover:border-obsidian-borderStrong">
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
          <div
            className="xl:col-span-7 space-y-5 animate-fade-up"
            style={{ animationDelay: "90ms" }}
          >
            <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-tactical-cyan/10 border border-tactical-cyan/30 text-[11px] font-mono tracking-wider text-tactical-cyan">
              <Terminal className="h-3.5 w-3.5" />
              <span>{t("auth.radarBadge")}</span>
            </div>
            <h1 className="font-display text-3xl sm:text-4xl xl:text-[2.6rem] font-bold tracking-tight text-white leading-[1.1]">
              {t("auth.heroTitle")}
            </h1>
            <p className="text-sm sm:text-base text-slate-400 leading-relaxed max-w-xl">
              {t("auth.heroSubtitle")}
            </p>
            <div className="flex items-center gap-2 text-[11px] font-mono text-slate-500 pt-1">
              <span className="h-1.5 w-1.5 rounded-full bg-tactical-emerald animate-pulse-soft" />
              <span>{t("auth.trustStrip")}</span>
            </div>
          </div>

          {/* Animated SVG Attack Surface Radar */}
          <div
            className="xl:col-span-5 flex justify-center animate-fade-up"
            style={{ animationDelay: "180ms" }}
          >
            <div className="relative w-64 h-64 animate-float-slow">
              <div
                className="absolute -inset-3 rounded-full opacity-60 blur-xl"
                style={{ background: "radial-gradient(circle, rgba(6,182,212,0.25) 0%, transparent 70%)" }}
              />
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

                  {/* Faint counter-rotating outer ring for depth */}
                  <g className="origin-center animate-radar-sweep-reverse" style={{ transformOrigin: "120px 120px" }}>
                    <circle cx="120" cy="120" r="102" fill="none" stroke="#06B6D4" strokeOpacity="0.12" strokeWidth="2" strokeDasharray="1 11" />
                  </g>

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

                  {RADAR_BLIPS.map((b, i) => (
                    <circle
                      key={i}
                      cx={b.cx}
                      cy={b.cy}
                      r={b.r}
                      fill={b.color}
                      className="animate-pulse-soft"
                      style={{ animationDelay: `${i * 400}ms` }}
                    />
                  ))}
                  <circle cx="120" cy="120" r="4" fill="#06B6D4" />
                </svg>

                <div className="absolute -bottom-3 px-3 py-1 rounded-md bg-obsidian-elevated border border-obsidian-border text-[10px] font-mono text-tactical-cyan flex items-center gap-1.5 shadow-cyanGlow">
                  <Radar className="h-3 w-3" />
                  <span>{t("auth.radarStatusLabel")}</span>
                </div>
              </div>
            </div>
          </div>
        </div>

        {/* Live radar caption row */}
        <div
          className="relative z-10 -mt-4 mb-2 flex flex-wrap items-center gap-x-5 gap-y-1.5 text-[11px] font-mono text-slate-500 animate-fade-up"
          style={{ animationDelay: "240ms" }}
        >
          <span>{t("auth.radarNodesTracked", { count: 128 })}</span>
          <span className="h-1 w-1 rounded-full bg-obsidian-borderStrong" />
          <span className="text-tactical-emerald">{t("auth.radarCircuitState")}</span>
        </div>

        {/* Bottom Hardened Telemetry Strip */}
        <div
          className="relative z-10 grid grid-cols-2 sm:grid-cols-4 gap-3 pt-4 border-t border-obsidian-border animate-fade-up"
          style={{ animationDelay: "300ms" }}
        >
          {[
            {
              icon: ShieldCheck,
              label: t("auth.telemetryGuardrail"),
              value: t("auth.telemetryGuardrailValue"),
              color: "text-tactical-emerald",
            },
            {
              icon: Lock,
              label: t("auth.telemetryProxy"),
              value: t("auth.telemetryProxyValue"),
              color: "text-tactical-cyan",
            },
            {
              icon: Fingerprint,
              label: t("auth.telemetryVault"),
              value: t("auth.telemetryVaultValue"),
              color: "text-indigo-300",
            },
            {
              icon: Terminal,
              label: t("auth.telemetryEngine"),
              value: t("auth.telemetryEngineValue"),
              color: "text-slate-200",
            },
          ].map((item, idx) => (
            <div
              key={idx}
              className="p-3 rounded-lg bg-obsidian-card/90 border border-obsidian-border transition-all duration-200 hover:border-obsidian-borderStrong hover:-translate-y-0.5 hover:shadow-tactical"
            >
              <div className="flex items-center gap-1.5 text-[10px] font-mono uppercase text-slate-500">
                <item.icon className="h-3 w-3 shrink-0" />
                <span className="truncate">{item.label}</span>
              </div>
              <div className={`mt-1 text-xs font-mono font-semibold ${item.color}`}>{item.value}</div>
            </div>
          ))}
        </div>
      </section>

      {/* Right Frosted Obsidian Auth Card */}
      <section className="lg:col-span-5 flex items-center justify-center p-6 sm:p-10 bg-[#070A10] relative overflow-hidden">
        <div
          className="pointer-events-none absolute -top-32 right-0 h-80 w-80 rounded-full opacity-10 blur-3xl"
          style={{ background: "radial-gradient(circle, #06B6D4 0%, transparent 70%)" }}
        />
        <div
          className="w-full max-w-md space-y-6 animate-fade-up relative z-10"
          style={{ animationDelay: "120ms" }}
        >
          <div className="auth-card-frame shadow-tactical">
            <div className="p-7 rounded-2xl bg-obsidian-card/95 backdrop-blur-md space-y-6">
              {/* Mode Switcher */}
              <div className="relative grid grid-cols-2 p-1 rounded-lg bg-obsidian-root border border-obsidian-border">
                <div
                  className="absolute inset-y-1 w-[calc(50%-4px)] rounded-md bg-obsidian-elevated border border-obsidian-borderStrong shadow-cyanGlow transition-transform duration-300 ease-out"
                  style={{ transform: mode === "signin" ? "translateX(0%)" : "translateX(calc(100% + 8px))" }}
                  aria-hidden="true"
                />
                <button
                  type="button"
                  onClick={() => {
                    setMode("signin");
                    setError(null);
                  }}
                  className={cn(
                    "relative z-10 py-2 text-xs font-semibold rounded-md transition-colors",
                    mode === "signin" ? "text-white" : "text-slate-400 hover:text-slate-200"
                  )}
                >
                  {t("auth.tabSignIn")}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setMode("signup");
                    setError(null);
                  }}
                  className={cn(
                    "relative z-10 py-2 text-xs font-semibold rounded-md transition-colors",
                    mode === "signup" ? "text-white" : "text-slate-400 hover:text-slate-200"
                  )}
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
                  <div className="grid sm:grid-cols-2 gap-3 animate-fade-up">
                    <div className="space-y-1.5">
                      <label className="text-xs font-medium text-slate-300">
                        {t("auth.fullNameLabel")}
                      </label>
                      <div className="auth-input rounded-lg">
                        <input
                          type="text"
                          value={fullName}
                          onChange={(e) => setFullName(e.target.value)}
                          placeholder={t("auth.fullNamePlaceholder")}
                          className="w-full px-3 py-2.5 bg-transparent text-sm text-white placeholder:text-slate-600 focus:outline-none"
                        />
                      </div>
                    </div>
                    <div className="space-y-1.5">
                      <label className="text-xs font-medium text-slate-300">
                        {t("auth.orgNameLabel")}
                      </label>
                      <div className="auth-input rounded-lg">
                        <input
                          type="text"
                          value={orgName}
                          onChange={(e) => setOrgName(e.target.value)}
                          placeholder={t("auth.orgNamePlaceholder")}
                          className="w-full px-3 py-2.5 bg-transparent text-sm text-white placeholder:text-slate-600 focus:outline-none"
                        />
                      </div>
                    </div>
                  </div>
                )}

                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-slate-300">
                    {t("auth.emailLabel")}
                  </label>
                  <div className="auth-input rounded-lg flex items-center gap-2 px-3.5">
                    <Mail className="h-4 w-4 text-slate-500 shrink-0" />
                    <input
                      type="email"
                      autoComplete="email"
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      placeholder={t("auth.emailPlaceholder")}
                      className="w-full py-2.5 bg-transparent text-sm font-mono text-white placeholder:text-slate-600 focus:outline-none"
                    />
                  </div>
                </div>

                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-slate-300">
                    {t("auth.passwordLabel")}
                  </label>
                  <div className="auth-input rounded-lg flex items-center gap-2 px-3.5">
                    <Lock className="h-4 w-4 text-slate-500 shrink-0" />
                    <input
                      type={showPassword ? "text" : "password"}
                      autoComplete={mode === "signin" ? "current-password" : "new-password"}
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder={t("auth.passwordPlaceholder")}
                      className="w-full py-2.5 bg-transparent text-sm font-mono text-white placeholder:text-slate-600 focus:outline-none"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((v) => !v)}
                      aria-label={showPassword ? t("auth.hidePassword") : t("auth.showPassword")}
                      className="shrink-0 text-slate-500 hover:text-tactical-cyan transition-colors"
                    >
                      {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                    </button>
                  </div>
                </div>

                {/* MFA-ready step-up indicator */}
                <div className="p-3 rounded-lg bg-obsidian-root/90 border border-obsidian-border flex items-start gap-3 transition-colors hover:border-obsidian-borderStrong">
                  <Fingerprint className="h-4 w-4 text-tactical-indigo shrink-0 mt-0.5" />
                  <div>
                    <div className="text-xs font-medium text-slate-200">
                      {t("auth.mfaBadgeTitle")}
                    </div>
                    <div className="text-[11px] text-slate-500 mt-0.5">{t("auth.mfaBadgeDesc")}</div>
                  </div>
                </div>

                {error && (
                  <div className="p-3 rounded-lg bg-tactical-crimson/10 border border-tactical-crimson/40 text-xs text-tactical-crimson flex items-center gap-2 animate-fade-up">
                    <ShieldAlert className="h-4 w-4 shrink-0" />
                    <span>{error}</span>
                  </div>
                )}

                <button
                  type="submit"
                  disabled={loading}
                  className="w-full py-2.5 px-4 rounded-lg bg-tactical-cyan hover:bg-cyan-400 text-obsidian-root font-semibold text-sm flex items-center justify-center gap-2 transition-all duration-200 shadow-cyanGlow hover:shadow-[0_0_30px_-4px_rgba(6,182,212,0.6)] hover:scale-[1.015] active:scale-[0.985] disabled:opacity-60 disabled:hover:scale-100"
                >
                  <span>
                    {loading
                      ? t("auth.authenticating")
                      : mode === "signin"
                      ? t("auth.submitSignIn")
                      : t("auth.submitSignUp")}
                  </span>
                  {loading ? (
                    <span className="h-4 w-4 rounded-full border-2 border-obsidian-root/40 border-t-obsidian-root animate-spin" />
                  ) : (
                    <ArrowRight className="h-4 w-4 transition-transform group-hover:translate-x-0.5" />
                  )}
                </button>
              </form>
            </div>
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