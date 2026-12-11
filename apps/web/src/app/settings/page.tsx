"use client";

import React, { useCallback, useEffect, useState } from "react";
import {
  CheckCircle2,
  Cpu,
  Globe,
  KeyRound,
  Lock,
  Radio,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Upload,
} from "lucide-react";
import { AppShell } from "@/components/AppShell";
import { useI18n } from "@/lib/i18n";
import {
  ApiError,
  deleteVaultSecret,
  fetchBridgeStatus,
  fetchVaultEntries,
  saveVaultProviderModel,
  saveVaultSecret,
} from "@/lib/api";
import type { BridgeServiceStatus, LlmProvider, VaultEntry } from "@/lib/types";
import { cn } from "@/lib/utils";

export default function SettingsPage() {
  const { t, locale, setLocale, availableLocales, registerLocalePack, activeKeyCount } =
    useI18n();

  const [loading, setLoading] = useState(true);
  const [apiError, setApiError] = useState<string | null>(null);
  const [vault, setVault] = useState<VaultEntry[]>([]);
  const [drafts, setDrafts] = useState<Record<string, string>>({});
  const [customModels, setCustomModels] = useState<Record<string, string>>({});
  const [customMode, setCustomMode] = useState<Record<string, boolean>>({});
  const [bridges, setBridges] = useState<BridgeServiceStatus[]>([]);
  const [checkingBridge, setCheckingBridge] = useState(false);
  const [toast, setToast] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const loadSettings = useCallback(async () => {
    setLoading(true);
    setApiError(null);
    try {
      const [vaultList, bridgeList] = await Promise.all([
        fetchVaultEntries(),
        fetchBridgeStatus(),
      ]);
      setVault(vaultList);
      setBridges(bridgeList);
    } catch (err) {
      if (err instanceof ApiError) {
        setApiError(
          err.unreachable
            ? t("common.apiUnreachable", { url: err.detail })
            : err.detail
        );
      } else {
        setApiError(t("auth.errorApiUnreachable"));
      }
      setVault([]);
      setBridges([]);
    } finally {
      setLoading(false);
    }
  }, [t]);

  useEffect(() => {
    void loadSettings();
  }, [loadSettings]);

  const showToast = (msg: string) => {
    setToast(msg);
    setTimeout(() => setToast(null), 3500);
  };

  const handleSaveSecret = async (provider: LlmProvider, label: string) => {
    const val = (drafts[provider] || "").trim();
    if (!val) return;
    setActionError(null);
    const entry = vault.find((v) => v.provider === provider);
    try {
      const saved = await saveVaultSecret(provider, val, entry?.selected_model);
      setVault((prev) =>
        prev.map((item) =>
          item.provider === provider
            ? {
                ...item,
                secret_id: saved.secretId ?? item.secret_id,
                configured: true,
                fingerprint: item.is_url
                  ? val
                  : `${val.slice(0, 6)}••••••${val.slice(-4)}`,
              }
            : item
        )
      );
      setDrafts((prev) => ({ ...prev, [provider]: "" }));
      showToast(t("settings.vaultSavedToast", { provider: label }));
    } catch (err) {
      const detail = err instanceof ApiError ? err.detail : t("auth.errorApiUnreachable");
      setActionError(t("common.requestFailed", { detail }));
    }
  };

  const handleSaveModel = async (provider: LlmProvider, label: string, modelName: string) => {
    const trimmed = modelName.trim();
    if (!trimmed) return;
    setActionError(null);
    try {
      await saveVaultProviderModel(provider, trimmed);
      setVault((prev) =>
        prev.map((item) =>
          item.provider === provider
            ? {
                ...item,
                selected_model: trimmed,
                models: item.models.includes(trimmed) ? item.models : [...item.models, trimmed],
              }
            : item
        )
      );
      setCustomMode((prev) => ({ ...prev, [provider]: false }));
      setCustomModels((prev) => ({ ...prev, [provider]: "" }));
      showToast(t("settings.vaultModelSavedToast", { provider: label, model: trimmed }));
    } catch (err) {
      const detail = err instanceof ApiError ? err.detail : t("auth.errorApiUnreachable");
      setActionError(t("common.requestFailed", { detail }));
    }
  };

  const handleDeleteSecret = async (entry: VaultEntry) => {
    if (!entry.secret_id) return;
    setActionError(null);
    try {
      await deleteVaultSecret(entry.secret_id);
      setVault((prev) =>
        prev.map((item) =>
          item.provider === entry.provider
            ? { ...item, secret_id: undefined, configured: false, fingerprint: "", updated_at: undefined }
            : item
        )
      );
      showToast(t("settings.vaultDeletedToast", { provider: entry.label }));
    } catch (err) {
      const detail = err instanceof ApiError ? err.detail : t("auth.errorApiUnreachable");
      setActionError(t("common.requestFailed", { detail }));
    }
  };

  const handleRecheckBridge = async () => {
    setCheckingBridge(true);
    setApiError(null);
    try {
      const list = await fetchBridgeStatus();
      setBridges(list);
    } catch (err) {
      if (err instanceof ApiError) {
        setApiError(
          err.unreachable
            ? t("common.apiUnreachable", { url: err.detail })
            : err.detail
        );
      } else {
        setApiError(t("auth.errorApiUnreachable"));
      }
    } finally {
      setCheckingBridge(false);
    }
  };

  const handleImportLanguagePack = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      try {
        const parsed = JSON.parse(String(reader.result)) as Record<string, unknown>;
        const meta = (parsed.meta as Record<string, string> | undefined) || {};
        const code = meta.localeCode || file.name.replace(/\.json$/i, "");
        const nativeName = meta.localeName || code.toUpperCase();
        registerLocalePack({
          code,
          nativeName,
          englishName: nativeName,
          fileName: file.name,
          direction: meta.direction === "rtl" ? "rtl" : "ltr",
          messages: parsed,
        });
        showToast(t("settings.languageImportSuccess", { name: `${nativeName} (${file.name})` }));
      } catch {
        setActionError(t("settings.languageImportError"));
      }
    };
    reader.readAsText(file);
  };

  const bridgeCopyMap: Record<BridgeServiceStatus["id"], { title: string; desc: string }> = {
    sandbox_executor: {
      title: t("settings.bridgeSandboxExecutor"),
      desc: t("settings.bridgeSandboxExecutorDesc"),
    },
    safety_proxy: {
      title: t("settings.bridgeSafetyProxy"),
      desc: t("settings.bridgeSafetyProxyDesc"),
    },
    burp_proxy: {
      title: t("settings.bridgeBurpProxy"),
      desc: t("settings.bridgeBurpProxyDesc"),
    },
    oxburp_stream: {
      title: t("settings.bridgeOxBurpStream"),
      desc: t("settings.bridgeOxBurpStreamDesc"),
    },
    burp_mcp: {
      title: t("settings.bridgeBurpMcp"),
      desc: t("settings.bridgeBurpMcpDesc"),
    },
  };

  return (
    <AppShell apiError={apiError} onRetry={loadSettings}>
      <div className="max-w-6xl mx-auto space-y-6">
        <div>
          <h1 className="font-display text-2xl sm:text-3xl font-bold text-white">
            {t("settings.pageTitle")}
          </h1>
          <p className="mt-1 text-sm text-slate-400">{t("settings.pageSubtitle")}</p>
        </div>

        {toast && (
          <div className="px-4 py-2.5 rounded-lg bg-tactical-emerald/12 border border-tactical-emerald/40 text-xs font-mono text-tactical-emerald flex items-center gap-2">
            <CheckCircle2 className="h-4 w-4 shrink-0" />
            <span>{toast}</span>
          </div>
        )}

        {actionError && (
          <div className="px-4 py-2.5 rounded-lg bg-tactical-crimson/12 border border-tactical-crimson/40 text-xs font-mono text-tactical-crimson flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 shrink-0" />
            <span>{actionError}</span>
          </div>
        )}

        {/* Section 1: BYOK Encrypted Vault */}
        <section className="rounded-xl tactical-card overflow-hidden">
          <div className="px-6 py-4 border-b border-obsidian-border flex items-center justify-between gap-4">
            <div>
              <div className="flex items-center gap-2">
                <KeyRound className="h-4 w-4 text-tactical-cyan" />
                <h2 className="font-display text-lg font-semibold text-white">
                  {t("settings.vaultTitle")}
                </h2>
              </div>
              <p className="mt-0.5 text-xs text-slate-400">{t("settings.vaultSubtitle")}</p>
            </div>
            <Lock className="h-4 w-4 text-tactical-emerald shrink-0" />
          </div>

          {loading ? (
            <div className="p-8 text-center font-mono text-xs text-slate-400">
              {t("app.loading")}
            </div>
          ) : vault.length === 0 ? (
            <div className="p-8 text-center font-mono text-xs text-slate-500">
              {t("settings.vaultEmpty")}
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-obsidian-border bg-obsidian-root/70 text-[11px] font-mono uppercase text-slate-500">
                    <th className="py-3 px-4">{t("settings.vaultColProvider")}</th>
                    <th className="py-3 px-4">{t("settings.vaultColModel")}</th>
                    <th className="py-3 px-4">{t("settings.vaultColStatus")}</th>
                    <th className="py-3 px-4">{t("settings.vaultColHint")}</th>
                    <th className="py-3 px-4">{t("settings.vaultColInput")}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-obsidian-border text-sm">
                  {vault.map((entry) => (
                    <tr key={entry.provider} className="hover:bg-obsidian-elevated/40">
                      <td className="py-3.5 px-4 font-medium text-white whitespace-nowrap">
                        {entry.label}
                      </td>
                      <td className="py-3.5 px-4">
                        <div className="space-y-1.5 min-w-[200px]">
                          <select
                            aria-label={t("settings.vaultColModel")}
                            value={customMode[entry.provider] ? "__custom__" : entry.selected_model}
                            onChange={(e) => {
                              const next = e.target.value;
                              if (next === "__custom__") {
                                setCustomMode((prev) => ({ ...prev, [entry.provider]: true }));
                                setCustomModels((prev) => ({
                                  ...prev,
                                  [entry.provider]: entry.selected_model,
                                }));
                              } else {
                                setCustomMode((prev) => ({ ...prev, [entry.provider]: false }));
                                void handleSaveModel(entry.provider, entry.label, next);
                              }
                            }}
                            className="w-full px-2.5 py-1.5 rounded-lg bg-obsidian-root border border-obsidian-border font-mono text-xs text-slate-200 focus:border-tactical-cyan focus:outline-none"
                          >
                            {entry.models.map((m) => (
                              <option key={m} value={m}>
                                {m}
                              </option>
                            ))}
                            <option value="__custom__">
                              {t("settings.vaultModelCustomOption")}
                            </option>
                          </select>
                          {customMode[entry.provider] && (
                            <div className="flex items-center gap-1.5">
                              <input
                                type="text"
                                value={customModels[entry.provider] || ""}
                                onChange={(e) =>
                                  setCustomModels((prev) => ({
                                    ...prev,
                                    [entry.provider]: e.target.value,
                                  }))
                                }
                                placeholder={t("settings.vaultModelCustomPlaceholder")}
                                className="flex-1 px-2.5 py-1 rounded-md bg-obsidian-root border border-obsidian-border font-mono text-[11px] text-white placeholder:text-slate-600 focus:border-tactical-cyan focus:outline-none"
                              />
                              <button
                                type="button"
                                onClick={() =>
                                  handleSaveModel(
                                    entry.provider,
                                    entry.label,
                                    customModels[entry.provider] || ""
                                  )
                                }
                                className="px-2 py-1 rounded-md bg-tactical-indigo/25 hover:bg-tactical-indigo/40 border border-tactical-indigo/50 text-[11px] font-mono text-indigo-200 whitespace-nowrap"
                              >
                                {t("settings.vaultSaveModel")}
                              </button>
                            </div>
                          )}
                        </div>
                      </td>
                      <td className="py-3.5 px-4">
                        <span
                          className={cn(
                            "inline-flex items-center px-2 py-0.5 rounded border text-[11px] font-mono",
                            entry.configured
                              ? "bg-tactical-emerald/15 text-tactical-emerald border-tactical-emerald/40"
                              : "bg-obsidian-root text-slate-500 border-obsidian-border"
                          )}
                        >
                          {entry.configured
                            ? t("settings.vaultConfigured")
                            : t("settings.vaultMissing")}
                        </span>
                      </td>
                      <td className="py-3.5 px-4 font-mono text-xs text-slate-400">
                        {entry.fingerprint || t("common.none")}
                      </td>
                      <td className="py-3.5 px-4">
                        <div className="flex items-center gap-2">
                          <input
                            type={entry.is_url ? "text" : "password"}
                            value={drafts[entry.provider] || ""}
                            onChange={(e) =>
                              setDrafts((prev) => ({
                                ...prev,
                                [entry.provider]: e.target.value,
                              }))
                            }
                            placeholder={
                              entry.is_url
                                ? t("settings.vaultOllamaPlaceholder")
                                : t("settings.vaultKeyPlaceholder")
                            }
                            className="flex-1 min-w-[200px] px-3 py-1.5 rounded-lg bg-obsidian-root border border-obsidian-border font-mono text-xs text-white placeholder:text-slate-600 focus:border-tactical-cyan focus:outline-none"
                          />
                          <button
                            type="button"
                            onClick={() => handleSaveSecret(entry.provider, entry.label)}
                            className="px-3 py-1.5 rounded-lg bg-tactical-cyan/15 hover:bg-tactical-cyan/25 border border-tactical-cyan/40 text-xs font-mono text-tactical-cyan whitespace-nowrap"
                          >
                            {t("settings.vaultSaveKey")}
                          </button>
                          {entry.configured && entry.secret_id && (
                            <button
                              type="button"
                              onClick={() => handleDeleteSecret(entry)}
                              aria-label={t("settings.vaultDeleteKey")}
                              className="p-1.5 rounded-lg bg-obsidian-root hover:bg-tactical-crimson/15 border border-obsidian-border text-slate-400 hover:text-tactical-crimson"
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        {/* Section 2: Sandbox Executor, BurpSuite, OxBurp & Safety Proxy Bridge */}
        <section className="p-6 rounded-xl tactical-card space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <div className="flex items-center gap-2">
                <Radio className="h-4 w-4 text-tactical-emerald" />
                <h2 className="font-display text-lg font-semibold text-white">
                  {t("settings.bridgeTitle")}
                </h2>
              </div>
              <p className="mt-0.5 text-xs text-slate-400">{t("settings.bridgeSubtitle")}</p>
            </div>

            <button
              type="button"
              onClick={handleRecheckBridge}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-obsidian-elevated hover:bg-obsidian-border border border-obsidian-borderStrong text-xs font-mono text-slate-200"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 text-tactical-cyan ${checkingBridge ? "animate-spin" : ""}`}
              />
              <span>{t("settings.bridgeTestButton")}</span>
            </button>
          </div>

          {loading ? (
            <div className="p-6 text-center font-mono text-xs text-slate-400">
              {t("app.loading")}
            </div>
          ) : bridges.length === 0 ? (
            <div className="p-6 rounded-lg bg-obsidian-root/70 border border-dashed border-obsidian-border text-center font-mono text-xs text-slate-500">
              {t("settings.bridgeEmpty")}
            </div>
          ) : (
            <div className="grid md:grid-cols-2 gap-3.5">
              {bridges.map((svc) => {
                const copy = bridgeCopyMap[svc.id];
                return (
                  <div
                    key={svc.id}
                    className={cn(
                      "p-4 rounded-xl bg-obsidian-root border border-obsidian-border space-y-2.5",
                      svc.id === "sandbox_executor" && "md:col-span-2 border-tactical-cyan/35"
                    )}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        {svc.id === "sandbox_executor" && (
                          <Cpu className="h-4 w-4 text-tactical-cyan" />
                        )}
                        <span className="font-display text-sm font-semibold text-white">
                          {copy.title}
                        </span>
                      </div>
                      <span
                        className={cn(
                          "px-2 py-0.5 rounded border text-[11px] font-mono uppercase",
                          svc.status === "online"
                            ? "bg-tactical-emerald/15 text-tactical-emerald border-tactical-emerald/40"
                            : svc.status === "degraded"
                            ? "bg-tactical-amber/15 text-tactical-amber border-tactical-amber/40"
                            : "bg-tactical-crimson/15 text-tactical-crimson border-tactical-crimson/40"
                        )}
                      >
                        {svc.status === "online"
                          ? t("common.online")
                          : svc.status === "degraded"
                          ? t("common.degraded")
                          : t("common.offline")}
                      </span>
                    </div>
                    <p className="text-xs text-slate-400">{copy.desc}</p>
                    <div className="flex items-center justify-between gap-2 pt-1 font-mono text-[11px] text-tactical-cyan">
                      <span className="truncate">{svc.endpoint}</span>
                      {svc.latency_ms !== undefined && (
                        <span className="text-slate-500 shrink-0">
                          {svc.latency_ms}
                          {t("common.msUnit")}
                        </span>
                      )}
                    </div>

                    {svc.tools && Object.keys(svc.tools).length > 0 && (
                      <div className="pt-2 border-t border-obsidian-border space-y-1.5">
                        <div className="text-[10px] font-mono uppercase tracking-wider text-slate-500">
                          {t("settings.bridgeSandboxToolsLabel")}
                        </div>
                        <div className="flex flex-wrap gap-1.5">
                          {Object.entries(svc.tools).map(([toolName, installed]) => (
                            <span
                              key={toolName}
                              className={cn(
                                "px-2 py-0.5 rounded border font-mono text-[11px]",
                                installed
                                  ? "bg-tactical-emerald/12 text-tactical-emerald border-tactical-emerald/35"
                                  : "bg-tactical-crimson/10 text-tactical-crimson border-tactical-crimson/35"
                              )}
                            >
                              {toolName}
                            </span>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </section>

        {/* Section 3: Extensible Language Pack Manager */}
        <section id="language" className="p-6 rounded-xl tactical-card space-y-5">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div>
              <div className="flex items-center gap-2">
                <Globe className="h-4 w-4 text-tactical-cyan" />
                <h2 className="font-display text-lg font-semibold text-white">
                  {t("settings.languageTitle")}
                </h2>
              </div>
              <p className="mt-1 text-xs text-slate-400 max-w-2xl">
                {t("settings.languageSubtitle")}
              </p>
            </div>

            <div className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-tactical-cyan/12 border border-tactical-cyan/40 text-xs font-mono text-tactical-cyan">
              <ShieldCheck className="h-3.5 w-3.5" />
              <span>{t("settings.languageKeyCount", { count: activeKeyCount })}</span>
            </div>
          </div>

          <div className="grid md:grid-cols-2 gap-4">
            <div className="p-4 rounded-xl bg-obsidian-root border border-obsidian-border space-y-3">
              <div className="text-xs font-mono uppercase text-slate-400">
                {t("settings.languageInstalledPacks")}
              </div>
              <div className="space-y-2">
                {availableLocales.map((pack) => (
                  <button
                    key={pack.code}
                    type="button"
                    onClick={() => setLocale(pack.code)}
                    className={cn(
                      "w-full px-3.5 py-2.5 rounded-lg border flex items-center justify-between text-left transition-colors",
                      locale === pack.code
                        ? "bg-tactical-cyan/15 border-tactical-cyan/50 text-white"
                        : "bg-obsidian-card border-obsidian-border text-slate-300 hover:border-obsidian-borderStrong"
                    )}
                  >
                    <div>
                      <div className="text-sm font-semibold">{pack.nativeName}</div>
                      <div className="font-mono text-[11px] text-slate-400">
                        src/locales/{pack.fileName}
                      </div>
                    </div>
                    {locale === pack.code && (
                      <span className="px-2 py-0.5 rounded bg-tactical-emerald/15 text-tactical-emerald border border-tactical-emerald/40 text-[10px] font-mono uppercase">
                        {t("common.active")}
                      </span>
                    )}
                  </button>
                ))}
              </div>
            </div>

            <div className="p-4 rounded-xl bg-obsidian-root border border-obsidian-border space-y-3">
              <div className="text-xs font-mono uppercase text-indigo-300">
                {t("settings.languageExtendTitle")}
              </div>
              <p className="text-xs text-slate-300 leading-relaxed">
                {t("settings.languageExtendStep1")}
              </p>
              <p className="text-xs text-slate-300 leading-relaxed">
                {t("settings.languageExtendStep2")}
              </p>

              <div className="pt-2 border-t border-obsidian-border flex items-center justify-between gap-3">
                <span className="text-xs font-mono text-slate-400">
                  {t("settings.languageImportLabel")}
                </span>
                <label className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-obsidian-elevated hover:bg-obsidian-border border border-obsidian-borderStrong text-xs font-mono text-tactical-cyan cursor-pointer">
                  <Upload className="h-3.5 w-3.5" />
                  <span>{t("settings.languageImportButton")}</span>
                  <input
                    type="file"
                    accept=".json"
                    onChange={handleImportLanguagePack}
                    className="hidden"
                  />
                </label>
              </div>
            </div>
          </div>
        </section>
      </div>
    </AppShell>
  );
}
