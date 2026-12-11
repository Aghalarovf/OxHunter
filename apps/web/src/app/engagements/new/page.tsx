"use client";

import React, { useState } from "react";
import { useRouter } from "next/navigation";
import {
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Cpu,
  FileUp,
  Layers,
  Plus,
  Rocket,
  Shield,
  ShieldCheck,
  Sparkles,
  Trash2,
  UserCheck,
} from "lucide-react";
import { AppShell } from "@/components/AppShell";
import { useI18n } from "@/lib/i18n";
import { ApiError, createAndStartEngagement, parseProgramIngest } from "@/lib/api";
import {
  DEFAULT_STAGE_CONFIGS,
  PRESET_STAGE_CONFIGS,
  PROVIDER_MODELS,
  STAGE_ROLES_ORDER,
} from "@/lib/models-catalog";
import type {
  AuthorizedAccount,
  EgressMode,
  LlmProvider,
  ScanDepthProfile,
  StageConfigItem,
  StageRole,
} from "@/lib/types";
import { formatCompactNumber } from "@/lib/utils";

export default function NewEngagementWizardPage() {
  const router = useRouter();
  const { t, tDynamic } = useI18n();
  const [step, setStep] = useState<1 | 2 | 3 | 4>(1);

  // Step 1: Multi-Source Ingest (clean empty initial values — zero hardcoded targets)
  const [name, setName] = useState("");
  const [programSource, setProgramSource] = useState<
    "hackerone" | "bugcrowd" | "intigriti" | "custom"
  >("hackerone");
  const [rawDump, setRawDump] = useState("");
  const [nakedDomains, setNakedDomains] = useState("");
  const [uploadedFiles, setUploadedFiles] = useState<string[]>([]);
  const [parsing, setParsing] = useState(false);
  const [parseMessage, setParseMessage] = useState<string | null>(null);
  const [ingestedEngagementId, setIngestedEngagementId] = useState<string | undefined>(undefined);

  // Step 2: Scope & Hardened Guardrails
  const [inScopeText, setInScopeText] = useState("");
  const [outOfScopeText, setOutOfScopeText] = useState("");
  const [allowLocalLab, setAllowLocalLab] = useState(false);
  const [accounts, setAccounts] = useState<AuthorizedAccount[]>([]);
  const [newAccRole, setNewAccRole] = useState<"actor_a" | "actor_b">("actor_a");
  const [newAccEmail, setNewAccEmail] = useState("");
  const [newAccUsername, setNewAccUsername] = useState("");
  const [identityFirewallEnabled, setIdentityFirewallEnabled] = useState(true);
  const [authRateCap, setAuthRateCap] = useState(8);
  const [maxRps, setMaxRps] = useState(8);
  const [maxConcurrency, setMaxConcurrency] = useState(12);
  const [cbThreshold, setCbThreshold] = useState(5);
  const [maxParallelHunters, setMaxParallelHunters] = useState(3);
  const [scanDepth, setScanDepth] = useState<ScanDepthProfile>("standard");
  const [egressMode, setEgressMode] = useState<EgressMode>("headless_saas");
  const [burpUpstreamUrl, setBurpUpstreamUrl] = useState("");

  // Step 3: Stage/Role Hybrid Model & Custom Objective Studio
  const [orchestrationMode, setOrchestrationMode] = useState<"crew" | "single">("crew");
  const [singleProvider, setSingleProvider] = useState<LlmProvider>("anthropic");
  const [singleModel, setSingleModel] = useState<string>(PROVIDER_MODELS[0].models[0]);
  const [singleCustomMode, setSingleCustomMode] = useState<boolean>(false);
  const [singleCustomModel, setSingleCustomModel] = useState<string>("");
  const [singleBudget, setSingleBudget] = useState<number>(250000);
  const [singleObjective, setSingleObjective] = useState<string>("");
  const [stageConfigs, setStageConfigs] = useState<StageConfigItem[]>(DEFAULT_STAGE_CONFIGS);

  const applySingleModelToAllStages = (
    provider: LlmProvider,
    model: string,
    budget: number,
    objective: string
  ) => {
    setStageConfigs((prev) =>
      prev.map((item) => ({
        ...item,
        provider,
        model: model.trim() || item.model,
        token_budget: budget,
        custom_objective: objective,
      }))
    );
  };

  const handleSwitchOrchestrationMode = (nextMode: "crew" | "single") => {
    setOrchestrationMode(nextMode);
    if (nextMode === "single") {
      setMaxParallelHunters((prev) => Math.min(prev, 2));
      const effectiveModel = singleCustomMode
        ? singleCustomModel.trim() || singleModel
        : singleModel;
      applySingleModelToAllStages(singleProvider, effectiveModel, singleBudget, singleObjective);
    }
  };

  // Submission & errors
  const [validationError, setValidationError] = useState<string | null>(null);
  const [launching, setLaunching] = useState(false);

  const stepsMeta = [
    { num: 1 as const, label: t("wizard.step1Short"), title: t("wizard.step1Title") },
    { num: 2 as const, label: t("wizard.step2Short"), title: t("wizard.step2Title") },
    { num: 3 as const, label: t("wizard.step3Short"), title: t("wizard.step3Title") },
    { num: 4 as const, label: t("wizard.step4Short"), title: t("wizard.step4Title") },
  ];

  const handleParseDump = async () => {
    if (!rawDump.trim()) return;
    setParsing(true);
    setParseMessage(null);
    setValidationError(null);
    try {
      const res = await parseProgramIngest({
        name: name.trim() || undefined,
        program_source: programSource,
        raw_text: rawDump,
      });
      if (res.engagement_id) {
        setIngestedEngagementId(res.engagement_id);
      }
      if (!name.trim() && res.extracted_name) {
        setName(res.extracted_name);
      }
      setInScopeText(res.in_scope_domains.join("\n"));
      setNakedDomains(res.in_scope_domains.join("\n"));
      setOutOfScopeText(res.out_of_scope_domains.join("\n"));
      setParseMessage(
        t("wizard.parsedSuccess", {
          inCount: res.in_scope_domains.length,
          outCount: res.out_of_scope_domains.length,
          rulesCount: res.rules_count,
        })
      );
    } catch (err) {
      const detail = err instanceof ApiError ? err.detail : t("auth.errorApiUnreachable");
      setValidationError(t("wizard.parseError", { detail }));
    } finally {
      setParsing(false);
    }
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const files = Array.from(e.target.files || []).map((f) => f.name);
    if (files.length) {
      setUploadedFiles((prev) => Array.from(new Set([...prev, ...files])));
    }
  };

  const addAuthorizedAccount = () => {
    if (!newAccEmail.trim() && !newAccUsername.trim()) return;
    setAccounts((prev) => [
      ...prev,
      {
        id: `acc-${Date.now()}`,
        role: newAccRole,
        email: newAccEmail.trim(),
        username: newAccUsername.trim(),
      },
    ]);
    setNewAccEmail("");
    setNewAccUsername("");
  };

  const updateStage = (role: StageRole, patch: Partial<StageConfigItem>) => {
    setStageConfigs((prev) =>
      prev.map((cfg) => {
        if (cfg.role !== role) return cfg;
        const updated = { ...cfg, ...patch };
        if (patch.provider) {
          const catalog = PROVIDER_MODELS.find((p) => p.provider === patch.provider);
          if (catalog && !catalog.models.includes(updated.model)) {
            updated.model = catalog.models[0];
          }
        }
        return updated;
      })
    );
  };

  const goNext = () => {
    setValidationError(null);
    if (step === 1) {
      if (!name.trim()) {
        setValidationError(t("wizard.validationNameRequired"));
        return;
      }
      if (nakedDomains.trim() && !inScopeText.trim()) {
        setInScopeText(nakedDomains.trim());
      }
      setStep(2);
    } else if (step === 2) {
      const domains = inScopeText
        .split(/\r?\n|,/)
        .map((s) => s.trim())
        .filter(Boolean);
      if (domains.length === 0) {
        setValidationError(t("wizard.validationScopeRequired"));
        return;
      }
      setStep(3);
    } else if (step === 3) {
      setStep(4);
    }
  };

  const handleLaunch = async () => {
    setValidationError(null);
    const effectiveScopeSource = inScopeText.trim() || nakedDomains.trim();
    const inScope = effectiveScopeSource
      .split(/\r?\n|,/)
      .map((s) => s.trim())
      .filter(Boolean);
    const outScope = outOfScopeText
      .split(/\r?\n|,/)
      .map((s) => s.trim())
      .filter(Boolean);

    if (!name.trim()) {
      setValidationError(t("wizard.validationNameRequired"));
      setStep(1);
      return;
    }
    if (inScope.length === 0 && !rawDump.trim()) {
      setValidationError(t("wizard.validationScopeRequired"));
      setStep(2);
      return;
    }
    setLaunching(true);

    try {
      const res = await createAndStartEngagement({
        existing_engagement_id: ingestedEngagementId,
        name: name.trim(),
        program_source: programSource,
        raw_program_dump: rawDump,
        in_scope_domains: inScope,
        out_of_scope_domains: outScope,
        authorized_test_accounts: accounts,
        identity_firewall_enabled: identityFirewallEnabled,
        auth_rate_cap_per_min: authRateCap,
        max_rps: maxRps,
        max_concurrency: maxConcurrency,
        circuit_breaker_threshold: cbThreshold,
        max_parallel_hunters: maxParallelHunters,
        scan_depth: scanDepth,
        allow_local_lab: allowLocalLab,
        egress_mode: egressMode,
        burp_upstream_url: egressMode === "burp_live" ? burpUpstreamUrl.trim() : undefined,
        uploaded_artifact_names: uploadedFiles,
        stage_configs: stageConfigs,
      });
      router.push(`/engagements/${res.id}`);
    } catch (err) {
      const detail = err instanceof ApiError ? err.detail : t("auth.errorApiUnreachable");
      setValidationError(t("wizard.launchError", { detail }));
      setLaunching(false);
    }
  };

  return (
    <AppShell>
      <div className="max-w-6xl mx-auto space-y-6">
        {/* Header */}
        <div>
          <h1 className="font-display text-2xl sm:text-3xl font-bold text-white">
            {t("wizard.pageTitle")}
          </h1>
          <p className="mt-1 text-sm text-slate-400">{t("wizard.pageSubtitle")}</p>
        </div>

        {/* Stepper */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
          {stepsMeta.map((s) => {
            const isCurrent = step === s.num;
            const isDone = step > s.num;
            return (
              <button
                key={s.num}
                type="button"
                onClick={() => {
                  if (nakedDomains.trim() && !inScopeText.trim()) {
                    setInScopeText(nakedDomains.trim());
                  }
                  setStep(s.num);
                }}
                className={`p-3.5 rounded-xl border text-left transition-colors ${
                  isCurrent
                    ? "bg-tactical-cyan/12 border-tactical-cyan/50 text-white"
                    : isDone
                    ? "bg-obsidian-card border-tactical-emerald/40 text-slate-200"
                    : "bg-obsidian-card border-obsidian-border text-slate-400"
                }`}
              >
                <div className="flex items-center justify-between text-xs font-mono">
                  <span>0{s.num}</span>
                  {isDone && <CheckCircle2 className="h-4 w-4 text-tactical-emerald" />}
                </div>
                <div className="mt-1 font-display font-semibold text-sm">{s.title}</div>
              </button>
            );
          })}
        </div>

        {validationError && (
          <div className="p-3.5 rounded-lg bg-tactical-crimson/12 border border-tactical-crimson/40 text-sm text-tactical-crimson">
            {validationError}
          </div>
        )}

        {/* STEP 1: Multi-Source Ingest */}
        {step === 1 && (
          <div className="p-6 rounded-xl tactical-card space-y-6">
            <div className="grid md:grid-cols-12 gap-4">
              <div className="md:col-span-7 space-y-1.5">
                <label className="text-xs font-medium text-slate-300">
                  {t("wizard.engagementNameLabel")}
                </label>
                <input
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder={t("wizard.engagementNamePlaceholder")}
                  className="w-full px-3.5 py-2.5 rounded-lg bg-obsidian-root border border-obsidian-border text-sm text-white placeholder:text-slate-600 focus:border-tactical-cyan focus:outline-none"
                />
              </div>

              <div className="md:col-span-5 space-y-1.5">
                <label className="text-xs font-medium text-slate-300">
                  {t("wizard.programSourceLabel")}
                </label>
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                  {(
                    [
                      ["hackerone", t("wizard.sourceHackerOne")],
                      ["bugcrowd", t("wizard.sourceBugcrowd")],
                      ["intigriti", t("wizard.sourceIntigriti")],
                      ["custom", t("wizard.sourceCustom")],
                    ] as const
                  ).map(([val, label]) => (
                    <button
                      key={val}
                      type="button"
                      onClick={() => setProgramSource(val)}
                      className={`py-2 px-2 rounded-lg text-xs font-mono border transition-colors ${
                        programSource === val
                          ? "bg-tactical-cyan/15 border-tactical-cyan/50 text-tactical-cyan"
                          : "bg-obsidian-root border-obsidian-border text-slate-400 hover:text-slate-200"
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              </div>
            </div>

            <div className="space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <label className="text-xs font-medium text-slate-300">
                  {t("wizard.rawDumpLabel")}
                </label>
                <button
                  type="button"
                  onClick={handleParseDump}
                  disabled={parsing || !rawDump.trim()}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-tactical-indigo/20 hover:bg-tactical-indigo/30 border border-tactical-indigo/45 text-xs font-mono text-indigo-200 disabled:opacity-50"
                >
                  <Sparkles className="h-3.5 w-3.5" />
                  <span>{parsing ? t("wizard.parsingDump") : t("wizard.parseDumpButton")}</span>
                </button>
              </div>
              <textarea
                rows={5}
                value={rawDump}
                onChange={(e) => setRawDump(e.target.value)}
                placeholder={t("wizard.rawDumpPlaceholder")}
                className="w-full p-3.5 rounded-lg bg-obsidian-root border border-obsidian-border font-mono text-xs text-slate-200 placeholder:text-slate-600 focus:border-tactical-cyan focus:outline-none"
              />
              {parseMessage && (
                <div className="text-xs font-mono text-tactical-emerald">{parseMessage}</div>
              )}
            </div>

            <div className="grid md:grid-cols-2 gap-5">
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-300">
                  {t("wizard.nakedDomainsLabel")}
                </label>
                <textarea
                  rows={5}
                  value={nakedDomains}
                  onChange={(e) => {
                    setNakedDomains(e.target.value);
                    setInScopeText(e.target.value);
                  }}
                  placeholder={t("wizard.nakedDomainsPlaceholder")}
                  className="w-full p-3.5 rounded-lg bg-obsidian-root border border-obsidian-border font-mono text-xs text-slate-200 placeholder:text-slate-600 focus:border-tactical-cyan focus:outline-none"
                />
              </div>

              <div className="p-4 rounded-xl bg-obsidian-root border border-dashed border-obsidian-borderStrong flex flex-col justify-between gap-3">
                <div>
                  <div className="flex items-center gap-2 text-sm font-medium text-white">
                    <FileUp className="h-4 w-4 text-tactical-cyan" />
                    <span>{t("wizard.uploadArtifactsTitle")}</span>
                  </div>
                  <p className="mt-1 text-xs text-slate-400">{t("wizard.uploadArtifactsDesc")}</p>
                </div>

                <label className="inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg bg-obsidian-card hover:bg-obsidian-elevated border border-obsidian-border text-xs font-mono text-tactical-cyan cursor-pointer">
                  <FileUp className="h-3.5 w-3.5" />
                  <span>{t("wizard.uploadButton")}</span>
                  <input
                    type="file"
                    multiple
                    accept=".har,.json,.yaml,.yml,.graphql,.gql"
                    onChange={handleFileChange}
                    className="hidden"
                  />
                </label>

                {uploadedFiles.length > 0 && (
                  <div className="space-y-1">
                    <div className="text-[11px] font-mono text-slate-500">
                      {t("wizard.uploadedFilesLabel")}
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {uploadedFiles.map((file) => (
                        <span
                          key={file}
                          className="px-2 py-0.5 rounded bg-tactical-cyan/15 text-tactical-cyan border border-tactical-cyan/35 text-[11px] font-mono"
                        >
                          {file}
                        </span>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            </div>
          </div>
        )}

        {/* STEP 2: Scope & Hardened Guardrails */}
        {step === 2 && (
          <div className="space-y-5">
            <div className="p-6 rounded-xl tactical-card grid md:grid-cols-2 gap-5">
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-tactical-emerald">
                  {t("wizard.inScopeLabel")}
                </label>
                <textarea
                  rows={4}
                  value={inScopeText}
                  onChange={(e) => setInScopeText(e.target.value)}
                  placeholder={t("wizard.inScopePlaceholder")}
                  className="w-full p-3 rounded-lg bg-obsidian-root border border-obsidian-border font-mono text-xs text-slate-200 placeholder:text-slate-600 focus:border-tactical-cyan focus:outline-none"
                />
              </div>

              <div className="space-y-1.5">
                <label className="text-xs font-medium text-tactical-crimson">
                  {t("wizard.outOfScopeLabel")}
                </label>
                <textarea
                  rows={4}
                  value={outOfScopeText}
                  onChange={(e) => setOutOfScopeText(e.target.value)}
                  placeholder={t("wizard.outOfScopePlaceholder")}
                  className="w-full p-3 rounded-lg bg-obsidian-root border border-obsidian-border font-mono text-xs text-slate-200 placeholder:text-slate-600 focus:border-tactical-crimson focus:outline-none"
                />
              </div>

              <label className="md:col-span-2 flex items-start gap-3 p-3.5 rounded-lg bg-obsidian-root border border-obsidian-border cursor-pointer">
                <input
                  type="checkbox"
                  checked={allowLocalLab}
                  onChange={(e) => setAllowLocalLab(e.target.checked)}
                  className="mt-1 accent-cyan-500"
                />
                <div>
                  <div className="text-xs font-semibold text-white">
                    {t("wizard.allowLocalLabLabel")}
                  </div>
                  <div className="text-xs text-slate-400 mt-0.5">
                    {t("wizard.allowLocalLabDesc")}
                  </div>
                </div>
              </label>
            </div>

            {/* Authorized Test Accounts + Identity Firewall */}
            <div className="p-6 rounded-xl tactical-card space-y-5">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div>
                  <div className="flex items-center gap-2">
                    <UserCheck className="h-4 w-4 text-tactical-violet" />
                    <h2 className="font-display text-base font-semibold text-white">
                      {t("wizard.authAccountsTitle")}
                    </h2>
                  </div>
                  <p className="mt-1 text-xs text-slate-400">{t("wizard.authAccountsDesc")}</p>
                </div>

                <label className="inline-flex items-center gap-2.5 px-3 py-2 rounded-lg bg-tactical-violet/12 border border-tactical-violet/40 text-xs text-purple-200 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={identityFirewallEnabled}
                    onChange={(e) => setIdentityFirewallEnabled(e.target.checked)}
                    className="accent-purple-500"
                  />
                  <span>{t("wizard.identityFirewallToggle")}</span>
                </label>
              </div>

              <div className="grid sm:grid-cols-12 gap-2.5">
                <select
                  value={newAccRole}
                  onChange={(e) => setNewAccRole(e.target.value as "actor_a" | "actor_b")}
                  aria-label={t("wizard.accountRoleLabel")}
                  className="sm:col-span-3 px-3 py-2 rounded-lg bg-obsidian-root border border-obsidian-border text-xs font-mono text-slate-200"
                >
                  <option value="actor_a">{t("wizard.accountRoleA")}</option>
                  <option value="actor_b">{t("wizard.accountRoleB")}</option>
                </select>
                <input
                  value={newAccEmail}
                  onChange={(e) => setNewAccEmail(e.target.value)}
                  placeholder={t("wizard.accountEmailPlaceholder")}
                  className="sm:col-span-4 px-3 py-2 rounded-lg bg-obsidian-root border border-obsidian-border text-xs font-mono text-white placeholder:text-slate-600"
                />
                <input
                  value={newAccUsername}
                  onChange={(e) => setNewAccUsername(e.target.value)}
                  placeholder={t("wizard.accountUsernamePlaceholder")}
                  className="sm:col-span-3 px-3 py-2 rounded-lg bg-obsidian-root border border-obsidian-border text-xs font-mono text-white placeholder:text-slate-600"
                />
                <button
                  type="button"
                  onClick={addAuthorizedAccount}
                  className="sm:col-span-2 inline-flex items-center justify-center gap-1 px-3 py-2 rounded-lg bg-obsidian-elevated hover:bg-obsidian-border border border-obsidian-borderStrong text-xs font-medium text-tactical-cyan"
                >
                  <Plus className="h-3.5 w-3.5" />
                  <span>{t("common.add")}</span>
                </button>
              </div>

              {accounts.length === 0 ? (
                <div className="p-4 rounded-lg bg-obsidian-root/70 border border-dashed border-obsidian-border text-xs font-mono text-slate-500">
                  {t("wizard.authAccountsEmpty")}
                </div>
              ) : (
                <div className="grid sm:grid-cols-2 gap-2.5">
                  {accounts.map((acc) => (
                    <div
                      key={acc.id}
                      className="flex items-center justify-between gap-3 px-3.5 py-2.5 rounded-lg bg-obsidian-root border border-obsidian-border"
                    >
                      <div className="min-w-0">
                        <span className="text-[10px] font-mono uppercase px-1.5 py-0.5 rounded bg-tactical-cyan/15 text-tactical-cyan mr-2">
                          {acc.role === "actor_a"
                            ? t("wizard.accountRoleA")
                            : t("wizard.accountRoleB")}
                        </span>
                        <span className="text-xs font-mono text-white">{acc.email}</span>
                        {acc.username && (
                          <span className="ml-2 text-xs font-mono text-slate-500">
                            ({acc.username})
                          </span>
                        )}
                      </div>
                      <button
                        type="button"
                        onClick={() => setAccounts((prev) => prev.filter((a) => a.id !== acc.id))}
                        aria-label={t("common.remove")}
                        className="text-slate-500 hover:text-tactical-crimson"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Anti-DoS Sliders & Egress Mode */}
            <div className="grid lg:grid-cols-2 gap-5">
              <div className="p-6 rounded-xl tactical-card space-y-4">
                <div className="flex items-center gap-2">
                  <Shield className="h-4 w-4 text-tactical-amber" />
                  <h2 className="font-display text-base font-semibold text-white">
                    {t("wizard.antiDosTitle")}
                  </h2>
                </div>
                <p className="text-xs text-slate-400">{t("wizard.antiDosDesc")}</p>

                <div className="space-y-3.5 pt-1">
                  <div>
                    <div className="flex justify-between text-xs font-mono mb-1">
                      <span className="text-slate-300">{t("wizard.authRateCapLabel")}</span>
                      <span className="text-tactical-violet">
                        {authRateCap} {t("common.reqPerMinUnit")}
                      </span>
                    </div>
                    <input
                      type="range"
                      min={3}
                      max={10}
                      value={authRateCap}
                      onChange={(e) => setAuthRateCap(Number(e.target.value))}
                      className="w-full accent-purple-500"
                    />
                  </div>

                  <div>
                    <div className="flex justify-between text-xs font-mono mb-1">
                      <span className="text-slate-300">{t("wizard.maxRpsLabel")}</span>
                      <span className="text-tactical-cyan">
                        {maxRps} {t("common.rpsUnit")}
                      </span>
                    </div>
                    <input
                      type="range"
                      min={1}
                      max={20}
                      value={maxRps}
                      onChange={(e) => setMaxRps(Number(e.target.value))}
                      className="w-full accent-cyan-500"
                    />
                  </div>

                  <div>
                    <div className="flex justify-between text-xs font-mono mb-1">
                      <span className="text-slate-300">{t("wizard.circuitBreakerThresholdLabel")}</span>
                      <span className="text-tactical-amber">{cbThreshold}</span>
                    </div>
                    <input
                      type="range"
                      min={2}
                      max={12}
                      value={cbThreshold}
                      onChange={(e) => setCbThreshold(Number(e.target.value))}
                      className="w-full accent-amber-500"
                    />
                  </div>

                  <div className="grid grid-cols-2 gap-3 pt-1">
                    <div>
                      <label className="text-[11px] font-mono text-slate-400">
                        {t("wizard.maxConcurrencyLabel")}
                      </label>
                      <input
                        type="number"
                        min={1}
                        max={40}
                        value={maxConcurrency}
                        onChange={(e) => setMaxConcurrency(Number(e.target.value))}
                        className="mt-1 w-full px-3 py-1.5 rounded-lg bg-obsidian-root border border-obsidian-border font-mono text-xs text-white"
                      />
                    </div>
                    <div>
                      <label className="text-[11px] font-mono text-slate-400">
                        {t("wizard.maxParallelHuntersLabel")}
                      </label>
                      <input
                        type="number"
                        min={1}
                        max={8}
                        value={maxParallelHunters}
                        onChange={(e) => setMaxParallelHunters(Number(e.target.value))}
                        className="mt-1 w-full px-3 py-1.5 rounded-lg bg-obsidian-root border border-obsidian-border font-mono text-xs text-white"
                      />
                    </div>
                  </div>

                  <div className="pt-3 border-t border-obsidian-border space-y-2">
                    <div>
                      <div className="text-xs font-mono text-slate-300">
                        {t("wizard.scanDepthTitle")}
                      </div>
                      <div className="text-[11px] text-slate-500">
                        {t("wizard.scanDepthDesc")}
                      </div>
                    </div>
                    <div className="grid sm:grid-cols-3 gap-2">
                      {(
                        [
                          ["fast", t("wizard.scanDepthFast"), t("wizard.scanDepthFastDesc")],
                          [
                            "standard",
                            t("wizard.scanDepthStandard"),
                            t("wizard.scanDepthStandardDesc"),
                          ],
                          ["deep", t("wizard.scanDepthDeep"), t("wizard.scanDepthDeepDesc")],
                        ] as const
                      ).map(([key, label, desc]) => (
                        <button
                          key={key}
                          type="button"
                          onClick={() => setScanDepth(key)}
                          className={`p-2.5 rounded-lg border text-left transition-colors ${
                            scanDepth === key
                              ? "bg-tactical-cyan/12 border-tactical-cyan/50 text-white"
                              : "bg-obsidian-root border-obsidian-border text-slate-400 hover:border-obsidian-borderStrong"
                          }`}
                        >
                          <div className="text-xs font-semibold">{label}</div>
                          <div className="mt-0.5 text-[10px] text-slate-400 leading-snug">
                            {desc}
                          </div>
                        </button>
                      ))}
                    </div>
                  </div>
                </div>
              </div>

              <div className="p-6 rounded-xl tactical-card space-y-4">
                <div className="flex items-center gap-2">
                  <Layers className="h-4 w-4 text-tactical-cyan" />
                  <h2 className="font-display text-base font-semibold text-white">
                    {t("wizard.egressModeTitle")}
                  </h2>
                </div>

                <div className="space-y-3">
                  <button
                    type="button"
                    onClick={() => setEgressMode("burp_live")}
                    className={`w-full p-4 rounded-xl border text-left transition-colors ${
                      egressMode === "burp_live"
                        ? "bg-tactical-cyan/12 border-tactical-cyan/50"
                        : "bg-obsidian-root border-obsidian-border hover:border-obsidian-borderStrong"
                    }`}
                  >
                    <div className="text-sm font-semibold text-white">
                      {t("wizard.modeBurpLive")}
                    </div>
                    <div className="mt-1 text-xs text-slate-400">
                      {t("wizard.modeBurpLiveDesc")}
                    </div>
                  </button>

                  <button
                    type="button"
                    onClick={() => setEgressMode("headless_saas")}
                    className={`w-full p-4 rounded-xl border text-left transition-colors ${
                      egressMode === "headless_saas"
                        ? "bg-tactical-indigo/15 border-tactical-indigo/50"
                        : "bg-obsidian-root border-obsidian-border hover:border-obsidian-borderStrong"
                    }`}
                  >
                    <div className="text-sm font-semibold text-white">
                      {t("wizard.modeHeadless")}
                    </div>
                    <div className="mt-1 text-xs text-slate-400">
                      {t("wizard.modeHeadlessDesc")}
                    </div>
                  </button>
                </div>

                {egressMode === "burp_live" && (
                  <div className="space-y-1.5 pt-1">
                    <label className="text-xs font-mono text-slate-400">
                      {t("wizard.burpUpstreamLabel")}
                    </label>
                    <input
                      value={burpUpstreamUrl}
                      onChange={(e) => setBurpUpstreamUrl(e.target.value)}
                      placeholder={t("wizard.burpUpstreamPlaceholder")}
                      className="w-full px-3 py-2 rounded-lg bg-obsidian-root border border-obsidian-border font-mono text-xs text-tactical-cyan placeholder:text-slate-600"
                    />
                  </div>
                )}
              </div>
            </div>
          </div>
        )}

        {/* STEP 3: Stage/Role Hybrid Model & Manual Custom Objective Studio */}
        {step === 3 && (
          <div className="p-6 rounded-xl tactical-card space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <div className="flex items-center gap-2">
                  <Cpu className="h-4 w-4 text-tactical-cyan" />
                  <h2 className="font-display text-lg font-semibold text-white">
                    {t("wizard.studioTitle")}
                  </h2>
                </div>
                <p className="mt-1 text-xs text-slate-400">{t("wizard.studioSubtitle")}</p>
              </div>

              {orchestrationMode === "crew" && (
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={() => setStageConfigs(PRESET_STAGE_CONFIGS.balanced)}
                    className="px-3 py-1.5 rounded-lg bg-obsidian-root hover:bg-obsidian-elevated border border-obsidian-border text-xs font-mono text-tactical-cyan"
                  >
                    {t("wizard.applyPresetBalanced")}
                  </button>
                  <button
                    type="button"
                    onClick={() => setStageConfigs(PRESET_STAGE_CONFIGS.deep_audit)}
                    className="px-3 py-1.5 rounded-lg bg-obsidian-root hover:bg-obsidian-elevated border border-obsidian-border text-xs font-mono text-indigo-300"
                  >
                    {t("wizard.applyPresetDeepAudit")}
                  </button>
                  <button
                    type="button"
                    onClick={() => setStageConfigs(PRESET_STAGE_CONFIGS.local)}
                    className="px-3 py-1.5 rounded-lg bg-obsidian-root hover:bg-obsidian-elevated border border-obsidian-border text-xs font-mono text-tactical-emerald"
                  >
                    {t("wizard.applyPresetLocal")}
                  </button>
                </div>
              )}
            </div>

            {/* Mode Selector: Crew vs Single Model */}
            <div className="grid sm:grid-cols-2 gap-3">
              <button
                type="button"
                onClick={() => handleSwitchOrchestrationMode("crew")}
                className={`p-4 rounded-xl border text-left transition-colors ${
                  orchestrationMode === "crew"
                    ? "bg-tactical-cyan/12 border-tactical-cyan/50 shadow-cyanGlow"
                    : "bg-obsidian-root border-obsidian-border hover:border-obsidian-borderStrong"
                }`}
              >
                <div className="font-display text-sm font-semibold text-white">
                  {t("wizard.studioModeCrew")}
                </div>
                <p className="mt-1 text-xs text-slate-400">{t("wizard.studioModeCrewDesc")}</p>
              </button>

              <button
                type="button"
                onClick={() => handleSwitchOrchestrationMode("single")}
                className={`p-4 rounded-xl border text-left transition-colors ${
                  orchestrationMode === "single"
                    ? "bg-tactical-indigo/15 border-tactical-indigo/55"
                    : "bg-obsidian-root border-obsidian-border hover:border-obsidian-borderStrong"
                }`}
              >
                <div className="font-display text-sm font-semibold text-white">
                  {t("wizard.studioModeSingle")}
                </div>
                <p className="mt-1 text-xs text-slate-400">{t("wizard.studioModeSingleDesc")}</p>
              </button>
            </div>

            {orchestrationMode === "single" ? (
              (() => {
                const providerEntry =
                  PROVIDER_MODELS.find((p) => p.provider === singleProvider) || PROVIDER_MODELS[0];
                const effectiveModel = singleCustomMode
                  ? singleCustomModel.trim() || singleModel
                  : singleModel;

                return (
                  <div className="p-5 rounded-xl bg-obsidian-root border border-obsidian-border space-y-4">
                    <div className="px-3 py-2 rounded-lg bg-tactical-indigo/12 border border-tactical-indigo/35 text-xs font-mono text-indigo-200 space-y-1">
                      <div>
                        {t("wizard.singleModelAppliedBanner", {
                          provider: providerEntry.label,
                          model: effectiveModel,
                        })}
                      </div>
                      <div className="text-[11px] text-tactical-cyan">
                        {t("wizard.singleModelConcurrencyNote")}
                      </div>
                    </div>

                    <div className="grid md:grid-cols-12 gap-4">
                      <div className="md:col-span-4">
                        <label className="block text-[10px] font-mono uppercase text-slate-400 mb-1.5">
                          {t("wizard.colProvider")}
                        </label>
                        <select
                          value={singleProvider}
                          onChange={(e) => {
                            const nextProv = e.target.value as LlmProvider;
                            const nextEntry =
                              PROVIDER_MODELS.find((p) => p.provider === nextProv) ||
                              PROVIDER_MODELS[0];
                            const nextDefaultModel = nextEntry.models[0];
                            setSingleProvider(nextProv);
                            setSingleModel(nextDefaultModel);
                            const modelToApply = singleCustomMode
                              ? singleCustomModel.trim() || nextDefaultModel
                              : nextDefaultModel;
                            applySingleModelToAllStages(
                              nextProv,
                              modelToApply,
                              singleBudget,
                              singleObjective
                            );
                          }}
                          className="w-full px-3 py-2 rounded-lg bg-obsidian-card border border-obsidian-border font-mono text-xs text-slate-200 focus:border-tactical-cyan focus:outline-none"
                        >
                          {PROVIDER_MODELS.map((p) => (
                            <option key={p.provider} value={p.provider}>
                              {p.label}
                            </option>
                          ))}
                        </select>
                      </div>

                      <div className="md:col-span-5">
                        <label className="block text-[10px] font-mono uppercase text-slate-400 mb-1.5">
                          {t("wizard.colModel")}
                        </label>
                        <select
                          value={singleCustomMode ? "__custom__" : singleModel}
                          onChange={(e) => {
                            const val = e.target.value;
                            if (val === "__custom__") {
                              setSingleCustomMode(true);
                              if (!singleCustomModel.trim()) {
                                setSingleCustomModel(singleModel);
                              }
                            } else {
                              setSingleCustomMode(false);
                              setSingleModel(val);
                              applySingleModelToAllStages(
                                singleProvider,
                                val,
                                singleBudget,
                                singleObjective
                              );
                            }
                          }}
                          className="w-full px-3 py-2 rounded-lg bg-obsidian-card border border-obsidian-border font-mono text-xs text-tactical-cyan focus:border-tactical-cyan focus:outline-none"
                        >
                          {providerEntry.models.map((m) => (
                            <option key={m} value={m}>
                              {m}
                            </option>
                          ))}
                          <option value="__custom__">
                            {t("wizard.singleModelCustomOption")}
                          </option>
                        </select>

                        {singleCustomMode && (
                          <div className="mt-2 space-y-1">
                            <label className="block text-[10px] font-mono uppercase text-slate-500">
                              {t("wizard.singleModelCustomLabel")}
                            </label>
                            <input
                              type="text"
                              value={singleCustomModel}
                              onChange={(e) => {
                                const customVal = e.target.value;
                                setSingleCustomModel(customVal);
                                if (customVal.trim()) {
                                  applySingleModelToAllStages(
                                    singleProvider,
                                    customVal,
                                    singleBudget,
                                    singleObjective
                                  );
                                }
                              }}
                              placeholder={t("wizard.singleModelCustomPlaceholder")}
                              className="w-full px-3 py-2 rounded-lg bg-obsidian-card border border-tactical-cyan/45 font-mono text-xs text-white placeholder:text-slate-600 focus:border-tactical-cyan focus:outline-none"
                            />
                          </div>
                        )}
                      </div>

                      <div className="md:col-span-3">
                        <label className="block text-[10px] font-mono uppercase text-slate-400 mb-1.5">
                          {t("wizard.singleModelGlobalBudget")}
                        </label>
                        <input
                          type="number"
                          step={50000}
                          min={50000}
                          value={singleBudget}
                          onChange={(e) => {
                            const nextBudget = Number(e.target.value) || 100000;
                            setSingleBudget(nextBudget);
                            applySingleModelToAllStages(
                              singleProvider,
                              effectiveModel,
                              nextBudget,
                              singleObjective
                            );
                          }}
                          className="w-full px-3 py-2 rounded-lg bg-obsidian-card border border-obsidian-border font-mono text-xs text-slate-200 focus:border-tactical-cyan focus:outline-none"
                        />
                      </div>
                    </div>

                    <div>
                      <label className="block text-[10px] font-mono uppercase text-slate-400 mb-1.5">
                        {t("wizard.singleModelGlobalObjective")}
                      </label>
                      <textarea
                        rows={3}
                        value={singleObjective}
                        onChange={(e) => {
                          const nextObj = e.target.value;
                          setSingleObjective(nextObj);
                          applySingleModelToAllStages(
                            singleProvider,
                            effectiveModel,
                            singleBudget,
                            nextObj
                          );
                        }}
                        placeholder={t("wizard.objectivePlaceholder")}
                        className="w-full px-3 py-2 rounded-lg bg-obsidian-card border border-obsidian-border text-xs text-slate-200 placeholder:text-slate-600 focus:border-tactical-cyan focus:outline-none"
                      />
                    </div>
                  </div>
                );
              })()
            ) : (
            <div className="space-y-3">
              {STAGE_ROLES_ORDER.map((role) => {
                const cfg = stageConfigs.find((c) => c.role === role)!;
                const providerEntry =
                  PROVIDER_MODELS.find((p) => p.provider === cfg.provider) || PROVIDER_MODELS[0];

                return (
                  <div
                    key={role}
                    className="p-4 rounded-xl bg-obsidian-root border border-obsidian-border grid lg:grid-cols-12 gap-3 items-start"
                  >
                    <div className="lg:col-span-3">
                      <div className="font-display text-sm font-semibold text-white">
                        {tDynamic(`roles.${role}`)}
                      </div>
                      <p className="mt-0.5 text-[11px] text-slate-500">
                        {tDynamic(`roles.${role}Desc`)}
                      </p>
                    </div>

                    <div className="lg:col-span-2">
                      <label className="block text-[10px] font-mono uppercase text-slate-500 mb-1">
                        {t("wizard.colProvider")}
                      </label>
                      <select
                        value={cfg.provider}
                        onChange={(e) =>
                          updateStage(role, { provider: e.target.value as LlmProvider })
                        }
                        className="w-full px-2.5 py-2 rounded-lg bg-obsidian-card border border-obsidian-border font-mono text-xs text-slate-200"
                      >
                        {PROVIDER_MODELS.map((p) => (
                          <option key={p.provider} value={p.provider}>
                            {p.label}
                          </option>
                        ))}
                      </select>
                    </div>

                    <div className="lg:col-span-3">
                      <label className="block text-[10px] font-mono uppercase text-slate-500 mb-1">
                        {t("wizard.colModel")}
                      </label>
                      <select
                        value={cfg.model}
                        onChange={(e) => updateStage(role, { model: e.target.value })}
                        className="w-full px-2.5 py-2 rounded-lg bg-obsidian-card border border-obsidian-border font-mono text-xs text-tactical-cyan"
                      >
                        {providerEntry.models.map((m) => (
                          <option key={m} value={m}>
                            {m}
                          </option>
                        ))}
                      </select>
                    </div>

                    <div className="lg:col-span-1">
                      <label className="block text-[10px] font-mono uppercase text-slate-500 mb-1">
                        {t("wizard.colBudget")}
                      </label>
                      <input
                        type="number"
                        step={50000}
                        min={50000}
                        value={cfg.token_budget}
                        onChange={(e) =>
                          updateStage(role, { token_budget: Number(e.target.value) || 100000 })
                        }
                        className="w-full px-2 py-2 rounded-lg bg-obsidian-card border border-obsidian-border font-mono text-xs text-slate-200"
                      />
                    </div>

                    <div className="lg:col-span-3">
                      <label className="block text-[10px] font-mono uppercase text-slate-500 mb-1">
                        {t("wizard.colObjective")}
                      </label>
                      <textarea
                        rows={2}
                        value={cfg.custom_objective}
                        onChange={(e) => updateStage(role, { custom_objective: e.target.value })}
                        placeholder={t("wizard.objectivePlaceholder")}
                        className="w-full px-2.5 py-1.5 rounded-lg bg-obsidian-card border border-obsidian-border text-xs text-slate-200 placeholder:text-slate-600 focus:border-tactical-cyan focus:outline-none"
                      />
                    </div>
                  </div>
                );
              })}
            </div>
            )}
          </div>
        )}

        {/* STEP 4: Policy Review & Launch */}
        {step === 4 && (
          <div className="p-6 rounded-xl tactical-card space-y-6">
            <div>
              <h2 className="font-display text-xl font-bold text-white">
                {t("wizard.reviewTitle")}
              </h2>
              <p className="mt-1 text-xs text-slate-400">{t("wizard.reviewSubtitle")}</p>
            </div>

            <div className="grid md:grid-cols-3 gap-4">
              <div className="p-4 rounded-xl bg-obsidian-root border border-obsidian-border space-y-2">
                <div className="text-xs font-mono uppercase text-tactical-cyan">
                  {t("wizard.reviewScopeCard")}
                </div>
                <div className="text-sm font-semibold text-white">{name}</div>
                <div className="font-mono text-xs text-slate-400 whitespace-pre-line">
                  {inScopeText}
                </div>
              </div>

              <div className="p-4 rounded-xl bg-obsidian-root border border-tactical-violet/35 space-y-2">
                <div className="text-xs font-mono uppercase text-tactical-violet flex items-center gap-1.5">
                  <ShieldCheck className="h-3.5 w-3.5" />
                  <span>{t("wizard.reviewGuardrailCard")}</span>
                </div>
                <div className="text-xs font-mono text-slate-200">
                  {t("wizard.reviewIdentityCount", { count: accounts.length })}
                </div>
                <div className="text-xs font-mono text-slate-400">
                  {t("wizard.reviewRpsSummary", {
                    rps: maxRps,
                    authCap: authRateCap,
                    cb: cbThreshold,
                  })}
                </div>
                <div className="text-xs font-mono text-tactical-emerald">
                  {t("wizard.reviewEgressSummary", {
                    mode:
                      egressMode === "burp_live"
                        ? t("app.burpLive")
                        : t("app.headlessMode"),
                  })}
                </div>
              </div>

              <div className="p-4 rounded-xl bg-obsidian-root border border-obsidian-border space-y-2">
                <div className="text-xs font-mono uppercase text-indigo-300">
                  {t("wizard.reviewModelsCard")}
                </div>
                <div className="space-y-1 text-xs font-mono">
                  {stageConfigs.map((cfg) => (
                    <div key={cfg.role} className="flex justify-between gap-2 text-slate-300">
                      <span className="truncate">{tDynamic(`roles.${cfg.role}`)}</span>
                      <span className="text-tactical-cyan shrink-0">
                        {cfg.model} ({formatCompactNumber(cfg.token_budget)})
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        )}

        {/* Footer Actions */}
        <div className="flex items-center justify-between pt-2">
          <button
            type="button"
            disabled={step === 1}
            onClick={() => setStep((prev) => (prev > 1 ? ((prev - 1) as 1 | 2 | 3 | 4) : prev))}
            className="inline-flex items-center gap-1.5 px-4 py-2.5 rounded-lg bg-obsidian-card hover:bg-obsidian-elevated border border-obsidian-border text-sm text-slate-300 disabled:opacity-40"
          >
            <ChevronLeft className="h-4 w-4" />
            <span>{t("common.back")}</span>
          </button>

          {step < 4 ? (
            <button
              type="button"
              onClick={goNext}
              className="inline-flex items-center gap-1.5 px-5 py-2.5 rounded-lg bg-tactical-cyan hover:bg-cyan-400 text-obsidian-root font-semibold text-sm shadow-cyanGlow"
            >
              <span>{t("common.next")}</span>
              <ChevronRight className="h-4 w-4" />
            </button>
          ) : (
            <button
              type="button"
              onClick={handleLaunch}
              disabled={launching}
              className="inline-flex items-center gap-2 px-6 py-2.5 rounded-lg bg-tactical-emerald hover:bg-emerald-400 text-obsidian-root font-semibold text-sm transition-colors disabled:opacity-60"
            >
              <Rocket className="h-4 w-4" />
              <span>{launching ? t("wizard.launching") : t("wizard.launchButton")}</span>
            </button>
          )}
        </div>
      </div>
    </AppShell>
  );
}
