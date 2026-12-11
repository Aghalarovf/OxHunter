import type {
  ActorSessionHealth,
  AuthMatrixRow,
  AuthResponse,
  AuthUser,
  BridgeServiceStatus,
  CreateEngagementPayload,
  DashboardSummary,
  EngagementDetail,
  EngagementSummary,
  FindingRecord,
  FindingVerdict,
  IngestParseResult,
  LlmProvider,
  MatrixCellStatus,
  OrchestratorState,
  OxBurpJsEntry,
  ReasoningEvent,
  SeverityLevel,
  StageConfigItem,
  StageRole,
  SurfaceGraphData,
  SurfaceGraphNode,
  TrafficRecord,
  VaultEntry,
  WaveWorker,
} from "./types";
import {
  DEMO_BRIDGE_STATUS,
  DEMO_DASHBOARD,
  DEMO_ENGAGEMENT_DETAIL,
  DEMO_FINDINGS,
  DEMO_GRAPH,
  DEMO_MATRIX,
  DEMO_OXBURP_JS,
  DEMO_REASONING_STREAM,
  DEMO_SESSIONS,
  DEMO_TRAFFIC,
  DEMO_VAULT,
  DEMO_WAVES,
} from "./demo-data";

export const API_BASE_URL =
  process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000/api/v1";

export const WS_BASE_URL =
  process.env.NEXT_PUBLIC_WS_URL ||
  API_BASE_URL.replace(/^http/, "ws").replace(/\/api\/v1\/?$/, "");

export interface RuntimeConfig {
  apiUrl: string;
  wsUrl: string;
  apiPort: string;
  publicHost?: string;
}

function isLocalhostHost(host: string): boolean {
  const h = host.trim().toLowerCase();
  return !h || h === "localhost" || h === "127.0.0.1" || h === "0.0.0.0" || h === "::1";
}

function isLocalhostUrl(url: string): boolean {
  try {
    const parsed = new URL(url);
    return isLocalhostHost(parsed.hostname);
  } catch {
    return (
      url.includes("://localhost") ||
      url.includes("://127.0.0.1") ||
      url.includes("://0.0.0.0")
    );
  }
}

function extractPortFromUrl(url: string, fallback = "8000"): string {
  try {
    const parsed = new URL(url);
    return parsed.port || fallback;
  } catch {
    return fallback;
  }
}

function computeBrowserAwareUrls(cfg: RuntimeConfig): RuntimeConfig {
  const apiPort = cfg.apiPort || extractPortFromUrl(cfg.apiUrl, "8000");
  let apiUrl = cfg.apiUrl.replace(/\/+$/, "");
  let wsUrl = cfg.wsUrl.replace(/\/+$/, "");

  if (typeof window !== "undefined") {
    const browserHost = window.location.hostname;
    const isRemoteBrowser = !isLocalhostHost(browserHost);
    const httpProto = window.location.protocol === "https:" ? "https:" : "http:";
    const wsProto = window.location.protocol === "https:" ? "wss:" : "ws:";

    if (isRemoteBrowser && isLocalhostUrl(apiUrl)) {
      apiUrl = `${httpProto}//${browserHost}:${apiPort}/api/v1`;
    }
    if (isRemoteBrowser && isLocalhostUrl(wsUrl)) {
      wsUrl = `${wsProto}//${browserHost}:${apiPort}`;
    }
  }

  return { apiUrl, wsUrl, apiPort, publicHost: cfg.publicHost };
}

let cachedRuntimeConfig: RuntimeConfig | null = null;
let runtimeConfigPromise: Promise<RuntimeConfig> | null = null;

export function getResolvedRuntimeConfigSync(): RuntimeConfig {
  if (cachedRuntimeConfig) return cachedRuntimeConfig;
  const fallbackPort = extractPortFromUrl(API_BASE_URL, "8000");
  return computeBrowserAwareUrls({
    apiUrl: API_BASE_URL,
    wsUrl: WS_BASE_URL,
    apiPort: fallbackPort,
  });
}

export function getResolvedApiBaseUrl(): string {
  return getResolvedRuntimeConfigSync().apiUrl;
}

export function getResolvedWsBaseUrl(): string {
  return getResolvedRuntimeConfigSync().wsUrl;
}

export async function loadRuntimeConfig(): Promise<RuntimeConfig> {
  if (cachedRuntimeConfig) return cachedRuntimeConfig;
  if (typeof window === "undefined") {
    return getResolvedRuntimeConfigSync();
  }
  if (!runtimeConfigPromise) {
    runtimeConfigPromise = (async () => {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 1500);
      try {
        const res = await fetch("/api/runtime-config", {
          cache: "no-store",
          signal: controller.signal,
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const raw = (await res.json()) as Partial<RuntimeConfig>;
        const apiPort = String(raw.apiPort || extractPortFromUrl(API_BASE_URL, "8000"));
        const resolved = computeBrowserAwareUrls({
          apiUrl: String(raw.apiUrl || API_BASE_URL),
          wsUrl: String(raw.wsUrl || WS_BASE_URL),
          apiPort,
          publicHost: raw.publicHost ? String(raw.publicHost) : undefined,
        });
        cachedRuntimeConfig = resolved;
        return resolved;
      } catch {
        const fallback = getResolvedRuntimeConfigSync();
        cachedRuntimeConfig = fallback;
        return fallback;
      } finally {
        clearTimeout(timer);
      }
    })();
  }
  return runtimeConfigPromise;
}

const TOKEN_STORAGE_KEY = "oxhunter_token";
const USER_STORAGE_KEY = "oxhunter_user";

export interface ApiResult<T> {
  data: T;
  live: boolean;
}

export function getStoredToken(): string | null {
  if (typeof window === "undefined") return null;
  try {
    return window.localStorage.getItem(TOKEN_STORAGE_KEY);
  } catch {
    return null;
  }
}

export function getStoredUser(): AuthUser | null {
  if (typeof window === "undefined") return null;
  try {
    const raw = window.localStorage.getItem(USER_STORAGE_KEY);
    return raw ? (JSON.parse(raw) as AuthUser) : null;
  } catch {
    return null;
  }
}

export function storeAuthSession(token: string, user: AuthUser): void {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.setItem(TOKEN_STORAGE_KEY, token);
    window.localStorage.setItem(USER_STORAGE_KEY, JSON.stringify(user));
  } catch {
    // Ignore storage write errors
  }
}

export function clearAuthSession(): void {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.removeItem(TOKEN_STORAGE_KEY);
    window.localStorage.removeItem(USER_STORAGE_KEY);
  } catch {
    // Ignore storage removal errors
  }
}

async function apiFetch<T>(
  path: string,
  options: RequestInit = {},
  timeoutMs = 3500
): Promise<T> {
  const { apiUrl } = await loadRuntimeConfig();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const token = getStoredToken();
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(options.headers as Record<string, string> | undefined),
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  try {
    const response = await fetch(`${apiUrl}${path}`, {
      ...options,
      headers,
      signal: controller.signal,
    });
    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }
    if (response.status === 204) {
      return undefined as T;
    }
    return (await response.json()) as T;
  } finally {
    clearTimeout(timer);
  }
}

export async function loginOperator(
  email: string,
  password: string
): Promise<ApiResult<AuthResponse>> {
  try {
    const res = await apiFetch<AuthResponse & { organization?: { name?: string } }>(
      "/auth/login",
      {
        method: "POST",
        body: JSON.stringify({ email, password }),
      }
    );
    const mergedUser: AuthUser = {
      ...res.user,
      organization_name: res.organization?.name || res.user.organization_name,
    };
    storeAuthSession(res.access_token, mergedUser);
    return { data: { ...res, user: mergedUser }, live: true };
  } catch {
    const previewRes: AuthResponse = {
      access_token: "oxhunter-preview-jwt-session",
      token_type: "bearer",
      user: {
        id: "usr-preview-01",
        email,
        full_name: email.split("@")[0] || "Operator",
        organization_id: "org-oxhunter-ops",
        organization_name: "OxHunter Ops",
        role: "admin",
      },
    };
    storeAuthSession(previewRes.access_token, previewRes.user);
    return { data: previewRes, live: false };
  }
}

export async function registerOperator(payload: {
  email: string;
  password: string;
  full_name: string;
  organization_name: string;
}): Promise<ApiResult<AuthResponse>> {
  try {
    const res = await apiFetch<AuthResponse & { organization?: { name?: string } }>(
      "/auth/register",
      {
        method: "POST",
        body: JSON.stringify(payload),
      }
    );
    const mergedUser: AuthUser = {
      ...res.user,
      organization_name: res.organization?.name || payload.organization_name,
    };
    storeAuthSession(res.access_token, mergedUser);
    return { data: { ...res, user: mergedUser }, live: true };
  } catch {
    const previewRes: AuthResponse = {
      access_token: "oxhunter-preview-jwt-session",
      token_type: "bearer",
      user: {
        id: "usr-preview-02",
        email: payload.email,
        full_name: payload.full_name || "Operator",
        organization_id: "org-oxhunter-ops",
        organization_name: payload.organization_name || "OxHunter Ops",
        role: "owner",
      },
    };
    storeAuthSession(previewRes.access_token, previewRes.user);
    return { data: previewRes, live: false };
  }
}

export async function fetchDashboardSummary(): Promise<ApiResult<DashboardSummary>> {
  try {
    const raw = await apiFetch<Record<string, unknown>>("/dashboard/summary");
    const kpis = (raw.kpis as Record<string, number> | undefined) || {};
    const sevMap = (raw.severity_breakdown as Record<string, number> | undefined) || {};
    const rawEngs = (raw.engagements as Array<Record<string, unknown>> | undefined) || [];
    const rawAudit = (raw.recent_audit as Array<Record<string, unknown>> | undefined) || [];

    const engagements: EngagementSummary[] = rawEngs.map((e) => {
      const cov = (e.coverage as { mapped?: number; deep?: number; unknown?: number }) || {};
      const stepStr = String(e.current_step || "STEP_1");
      const modeStr = String(e.burp_mode || "headless_saas");
      return {
        id: String(e.id || ""),
        slug: String(e.slug || ""),
        name: String(e.name || ""),
        target_root: String(e.target_url || e.slug || ""),
        program_source: (e.platform as EngagementSummary["program_source"]) || "custom",
        state: (e.status as OrchestratorState) || "STEP1_WAVE_HUNT",
        active_step: stepStr.includes("2") ? 2 : 1,
        egress_mode: modeStr.includes("burp") ? "burp_live" : "headless_saas",
        coverage: {
          mapped: Number(cov.mapped || 0),
          deep: Number(cov.deep || 0),
          unknown: Number(cov.unknown || 0),
        },
        verified_findings: Number(e.verified_findings || 0),
        critical_count: 0,
        high_count: 0,
        live_rps: Number(e.rps_limit || 0),
        max_rps: Number(e.rps_limit || 8),
        token_spend_usd: Number(e.spent_usd || 0),
        tokens_used: Number(e.total_tokens || 0),
        token_budget: Number(e.token_budget_usd || 25) * 100000,
        blocked_events: 0,
        active_waves: 0,
        max_parallel_hunters: 3,
        updated_at: String(e.updated_at || ""),
      };
    });

    const summary: DashboardSummary = {
      active_hunts: Number(kpis.active_hunts ?? engagements.length),
      running_waves: Number(kpis.active_hunts ?? 0) * 2,
      verified_findings: Number(kpis.verified_findings ?? 0),
      critical_findings: Number(sevMap.critical ?? 0),
      high_findings: Number(sevMap.high ?? 0),
      blocked_guardrail_events: Number(kpis.blocked_guardrail_events ?? 0),
      total_token_spend_usd: Number(kpis.total_token_spend_usd ?? 0),
      total_tokens_used: Number(kpis.total_tokens ?? 0),
      severity_breakdown: [
        { severity: "CRITICAL", count: Number(sevMap.critical ?? 0) },
        { severity: "HIGH", count: Number(sevMap.high ?? 0) },
        { severity: "MEDIUM", count: Number(sevMap.medium ?? 0) },
        { severity: "LOW", count: Number(sevMap.low ?? 0) },
      ],
      telemetry_series: DEMO_DASHBOARD.telemetry_series,
      engagements,
      recent_guardrail_events: rawAudit.slice(0, 6).map((a, idx) => ({
        id: String(a.id || `audit-${idx}`),
        timestamp: String(a.created_at || "").slice(11, 19) || "live",
        engagement_id: String(a.engagement_id || ""),
        engagement_name: String(a.action || "audit"),
        method: "POLICY",
        url: String(a.message || ""),
        status_code: String(a.severity || "").toLowerCase() === "warning" ? 403 : 200,
        reason: String(a.action || "audit"),
        actor: "control-plane",
      })),
    };

    return { data: summary, live: true };
  } catch {
    return { data: DEMO_DASHBOARD, live: false };
  }
}

export async function parseProgramIngest(payload: {
  name?: string;
  program_source: string;
  raw_text: string;
}): Promise<ApiResult<IngestParseResult>> {
  try {
    const res = await apiFetch<{
      engagement?: { id?: string; in_scope?: string[]; out_of_scope?: string[]; name?: string };
      receipt?: { in_scope_count?: number; out_of_scope_count?: number };
    }>("/engagements/ingest", {
      method: "POST",
      body: JSON.stringify({
        name: payload.name || undefined,
        source_type: payload.program_source || "auto",
        raw_content: payload.raw_text,
      }),
    });
    const inScope = res.engagement?.in_scope || [];
    const outScope = res.engagement?.out_of_scope || [];
    return {
      data: {
        engagement_id: res.engagement?.id,
        in_scope_domains: inScope,
        out_of_scope_domains: outScope,
        rules_count: Math.max(1, inScope.length + outScope.length),
        extracted_name: res.engagement?.name,
      },
      live: true,
    };
  } catch {
    const domains = Array.from(
      new Set(
        (payload.raw_text.match(/(?:\*\.)?[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+/g) || []).filter(
          (d) => !d.endsWith(".json") && !d.endsWith(".yaml")
        )
      )
    );
    const outScope = domains.filter(
      (d) => d.includes("status.") || d.includes("blog.") || d.includes("marketing.")
    );
    const inScope = domains.filter((d) => !outScope.includes(d));
    return {
      data: {
        in_scope_domains:
          inScope.length > 0 ? inScope : ["api.acme-pay.example", "app.acme-pay.example"],
        out_of_scope_domains: outScope.length > 0 ? outScope : ["status.acme-pay.example"],
        rules_count: Math.max(
          3,
          payload.raw_text.split("\n").filter((l) => l.trim().length > 0).length
        ),
      },
      live: false,
    };
  }
}

export async function createAndStartEngagement(
  payload: CreateEngagementPayload
): Promise<ApiResult<{ id: string }>> {
  try {
    const mappedStages = payload.stage_configs.map((cfg) => ({
      stage_role: cfg.role,
      provider: cfg.provider,
      model_name: cfg.model,
      max_tokens: Math.min(32768, Math.max(1024, Math.round(cfg.token_budget / 50))),
      budget_cap_usd: Math.max(1, Number((cfg.token_budget / 50000).toFixed(2))),
      custom_objective: cfg.custom_objective,
      enabled: true,
    }));

    const baseFields = {
      name: payload.name,
      target_url: payload.in_scope_domains[0]
        ? `https://${payload.in_scope_domains[0].replace(/^\*\./, "")}`
        : "",
      in_scope: payload.in_scope_domains,
      out_of_scope: payload.out_of_scope_domains,
      authorized_test_accounts: payload.authorized_test_accounts
        .flatMap((a) => [a.email, a.username])
        .filter(Boolean),
      allow_local_lab: payload.allow_local_lab,
      identity_firewall_enabled: payload.identity_firewall_enabled,
      rps_limit: payload.max_rps,
      auth_rate_cap_per_min: payload.auth_rate_cap_per_min,
      circuit_breaker_enabled: payload.circuit_breaker_threshold > 0,
      burp_mode: payload.egress_mode === "burp_live" ? "local_live_burp" : "headless_saas",
      burp_upstream_url: payload.burp_upstream_url || "",
      max_parallel_hunters: payload.max_parallel_hunters,
    };

    let engagementId = payload.existing_engagement_id;
    if (engagementId) {
      await apiFetch(`/engagements/${engagementId}`, {
        method: "PATCH",
        body: JSON.stringify(baseFields),
      });
      await apiFetch(`/engagements/${engagementId}/stage-configs`, {
        method: "PUT",
        body: JSON.stringify({ stages: mappedStages }),
      });
    } else if (payload.raw_program_dump && payload.raw_program_dump.trim()) {
      const ingested = await apiFetch<{ engagement: { id: string } }>("/engagements/ingest", {
        method: "POST",
        body: JSON.stringify({
          name: payload.name,
          source_type: payload.program_source,
          raw_content: payload.raw_program_dump,
          domains: payload.in_scope_domains,
          authorized_test_accounts: baseFields.authorized_test_accounts,
          allow_local_lab: payload.allow_local_lab,
          rps_limit: payload.max_rps,
          auth_rate_cap_per_min: payload.auth_rate_cap_per_min,
          burp_mode: baseFields.burp_mode,
          burp_upstream_url: baseFields.burp_upstream_url,
          max_parallel_hunters: payload.max_parallel_hunters,
          stage_configs: mappedStages,
        }),
      });
      engagementId = ingested.engagement.id;
    } else {
      const created = await apiFetch<{ id: string }>("/engagements", {
        method: "POST",
        body: JSON.stringify({
          ...baseFields,
          platform: payload.program_source,
          stage_configs: mappedStages,
        }),
      });
      engagementId = created.id;
    }

    await apiFetch(`/engagements/${engagementId}/start`, { method: "POST" }).catch(() => undefined);
    return { data: { id: engagementId }, live: true };
  } catch {
    return { data: { id: DEMO_ENGAGEMENT_DETAIL.id }, live: false };
  }
}

function normalizeMatrixStatus(val: unknown): MatrixCellStatus {
  const s = String(val || "").toLowerCase();
  if (s.includes("leak") || s.includes("idor") || s.includes("vuln")) return "leak";
  if (s.includes("stale")) return "stale";
  if (s.includes("200") || s.includes("allow") || s.includes("ok")) return "allow";
  if (s.includes("401") || s.includes("403") || s.includes("deny") || s.includes("denied")) {
    return "denied";
  }
  return "untested";
}

export async function fetchEngagementBundle(id: string): Promise<
  ApiResult<{
    detail: EngagementDetail;
    waves: WaveWorker[];
    reasoning: ReasoningEvent[];
    graph: SurfaceGraphData;
    matrix: AuthMatrixRow[];
    traffic: TrafficRecord[];
    oxburpJs: OxBurpJsEntry[];
    sessions: ActorSessionHealth[];
  }>
> {
  try {
    const [rawEng, rawGraph, rawMatrix, rawTraffic, rawSessions] = await Promise.all([
      apiFetch<Record<string, unknown>>(`/engagements/${id}`),
      apiFetch<Record<string, unknown>>(`/engagements/${id}/graph`).catch(() => null),
      apiFetch<Record<string, unknown>>(`/engagements/${id}/matrix`).catch(() => null),
      apiFetch<Record<string, unknown>>(`/engagements/${id}/traffic`).catch(() => null),
      apiFetch<Array<Record<string, unknown>>>(`/engagements/${id}/sessions`).catch(() => null),
    ]);

    const latestRun = (rawEng.latest_run as Record<string, unknown> | null) || null;
    const rawWaves = (rawEng.wave_jobs as Array<Record<string, unknown>> | undefined) || [];
    const rawStages = (rawEng.stage_configs as Array<Record<string, unknown>> | undefined) || [];
    const rawEvents = (rawEng.recent_events as Array<Record<string, unknown>> | undefined) || [];

    const detail: EngagementDetail = {
      id: String(rawEng.id || id),
      slug: String(rawEng.slug || id),
      name: String(rawEng.name || id),
      target_root: String(rawEng.target_url || rawEng.slug || ""),
      program_source: (rawEng.platform as EngagementDetail["program_source"]) || "custom",
      state: (rawEng.status as OrchestratorState) || "STEP1_WAVE_HUNT",
      active_step: String(rawEng.current_step || "STEP_1").includes("2") ? 2 : 1,
      egress_mode: String(rawEng.burp_mode || "").includes("burp")
        ? "burp_live"
        : "headless_saas",
      coverage: {
        mapped: Number(rawEng.coverage_mapped || 0),
        deep: Number(rawEng.coverage_deep || 0),
        unknown: Number(rawEng.coverage_unknown || 0),
      },
      verified_findings: 0,
      critical_count: 0,
      high_count: 0,
      live_rps: Number(latestRun?.current_rps ?? 0),
      max_rps: Number(rawEng.rps_limit || 8),
      token_spend_usd: Number(rawEng.spent_usd || 0),
      tokens_used: Number(rawEng.total_tokens || 0),
      token_budget: Number(rawEng.token_budget_usd || 25) * 100000,
      blocked_events: Number(rawTraffic?.blocked_count || 0),
      active_waves: rawWaves.filter((w) => String(w.status) === "RUNNING").length,
      max_parallel_hunters: Number(rawEng.max_parallel_hunters || 3),
      updated_at: String(rawEng.updated_at || "live"),
      in_scope_domains: (rawEng.in_scope as string[] | undefined) || [],
      out_of_scope_domains: (rawEng.out_of_scope as string[] | undefined) || [],
      authorized_test_accounts: ((rawEng.authorized_test_accounts as string[] | undefined) || []).map(
        (acc, idx) => ({
          id: `acc-${idx}`,
          role: idx % 2 === 0 ? "actor_a" : "actor_b",
          email: acc,
          username: acc.split("@")[0] || acc,
        })
      ),
      identity_firewall_enabled: Boolean(rawEng.identity_firewall_enabled ?? true),
      auth_rate_cap_per_min: Number(rawEng.auth_rate_cap_per_min || 8),
      circuit_breaker_threshold: 5,
      allow_local_lab: Boolean(rawEng.allow_local_lab ?? false),
      burp_upstream_url: String(rawEng.burp_upstream_url || ""),
      stage_configs: rawStages.map((s) => ({
        role: (s.stage_role as StageRole) || "coordinator",
        provider: (s.provider as LlmProvider) || "anthropic",
        model: String(s.model_name || "claude-sonnet-4-20250514"),
        token_budget: Number(s.max_tokens || 4096) * 50,
        custom_objective: String(s.custom_objective || ""),
      })),
    };

    const waves: WaveWorker[] =
      rawWaves.length > 0
        ? rawWaves.map((w, idx) => ({
            id: String(w.id || `w-${idx}`),
            name: String(w.worker_name || `Wave-${idx + 1}`),
            role: (w.stage_role as StageRole) || "wave_hunter",
            status: (String(w.status || "RUNNING").toUpperCase() as WaveWorker["status"]),
            model: String(w.model_name || ""),
            target_surface: String(w.target_path || "/"),
            progress: String(w.status).toUpperCase() === "COMPLETED" ? 100 : 50,
            findings_proposed: 0,
            objective: String(w.summary || w.hunt_kind || ""),
          }))
        : DEMO_WAVES;

    const reasoning: ReasoningEvent[] =
      rawEvents.length > 0
        ? rawEvents.map((ev, idx) => {
            const evType = String(ev.type || "");
            const body = (ev.payload as Record<string, unknown> | undefined) || ev;
            const message =
              typeof body.message === "string"
                ? body.message
                : typeof body.objective === "string"
                ? body.objective
                : typeof body.summary === "string"
                ? body.summary
                : typeof body.to === "string"
                ? `${String(body.from || "")} -> ${body.to}`.trim()
                : typeof ev.message === "string"
                ? ev.message
                : JSON.stringify(body);
            return {
              id: String(ev.event_id || ev.id || `ev-${idx}`),
              timestamp: String(ev.timestamp || "").slice(11, 19) || "live",
              agent: String(body.agent || body.worker_name || evType || "orchestrator"),
              stage: ((body.stage_role || ev.stage_role) as StageRole) || "coordinator",
              kind:
                evType === "objective_injected"
                  ? "objective"
                  : evType === "finding_verified"
                  ? "finding"
                  : "thought",
              tool_name: evType || undefined,
              message,
              status:
                evType === "finding_verified"
                  ? "verified"
                  : evType === "kill_switch"
                  ? "blocked"
                  : "ok",
            };
          })
        : DEMO_REASONING_STREAM;

    const graphNodesRaw = (rawGraph?.nodes as Array<Record<string, unknown>> | undefined) || [];
    const graphEdgesRaw = (rawGraph?.edges as Array<Record<string, unknown>> | undefined) || [];
    const graph: SurfaceGraphData =
      graphNodesRaw.length > 0
        ? {
            nodes: graphNodesRaw.map((n, idx) => {
              const d = (n.data as Record<string, unknown> | undefined) || {};
              const rawType = String(d.kind || n.type || "route");
              const mappedType: SurfaceGraphNode["type"] =
                rawType === "target" ||
                rawType === "subdomain" ||
                rawType === "route" ||
                rawType === "joint" ||
                rawType === "finding"
                  ? rawType
                  : rawType === "domain"
                  ? "subdomain"
                  : "route";
              return {
                id: String(n.id || `n-${idx}`),
                type: mappedType,
                label: String(d.label || n.id || ""),
                subtitle: String(d.subtitle || d.status || mappedType),
                metadata: Object.fromEntries(
                  Object.entries(d).map(([k, v]) => [k, typeof v === "number" ? v : String(v)])
                ),
                position: (n.position as { x: number; y: number }) || { x: idx * 220, y: 100 },
              };
            }),
            edges: graphEdgesRaw.map((e, idx) => ({
              id: String(e.id || `e-${idx}`),
              source: String(e.source || ""),
              target: String(e.target || ""),
              label: e.label ? String(e.label) : undefined,
              animated: Boolean(e.animated),
            })),
          }
        : DEMO_GRAPH;

    const matrixRowsRaw = (rawMatrix?.rows as Array<Record<string, unknown>> | undefined) || [];
    const matrix: AuthMatrixRow[] =
      matrixRowsRaw.length > 0
        ? matrixRowsRaw.map((r, idx) => ({
            id: `m-${idx}`,
            method: String(r.method || "GET"),
            endpoint: String(r.endpoint || r.path || r.node || "/"),
            surface: String(r.surface || r.note || "API"),
            unauth: normalizeMatrixStatus(r.unauth),
            actor_a: normalizeMatrixStatus(r.userA ?? r.actor_a),
            actor_b: normalizeMatrixStatus(r.userB ?? r.actor_b),
            depth: "mapped",
            note: r.note ? String(r.note) : undefined,
          }))
        : DEMO_MATRIX;

    const trafficEventsRaw =
      (rawTraffic?.events as Array<Record<string, unknown>> | undefined) || [];
    const traffic: TrafficRecord[] =
      trafficEventsRaw.length > 0
        ? trafficEventsRaw.map((ev, idx) => ({
            id: String(ev.id || `tr-${idx}`),
            timestamp: String(ev.created_at || "").slice(11, 19) || "live",
            method: String(ev.method || "GET"),
            url: String(ev.url || ev.path || ""),
            actor: String(ev.source || "sandbox"),
            status_code: Number(ev.status_code || 0),
            latency_ms: Number(ev.elapsed_ms || 0),
            verdict: ev.blocked ? "policy_blocked" : "allowed",
            block_reason: ev.block_reason ? String(ev.block_reason) : undefined,
            source: ev.source === "oxburp" ? "oxburp" : "safety_proxy",
          }))
        : DEMO_TRAFFIC;

    const jsRaw = (rawTraffic?.js_files as Array<Record<string, unknown>> | undefined) || [];
    const oxburpJs: OxBurpJsEntry[] =
      jsRaw.length > 0
        ? jsRaw.map((j, idx) => ({
            id: `js-${idx}`,
            file_url: String(j.js_name || j.url || j.file_url || j.file || `bundle-${idx}.js`),
            discovered_routes:
              (j.extracted_routes as string[] | undefined) ||
              (j.routes as string[] | undefined) ||
              [],
            hints:
              (j.hints as string[] | undefined) ||
              (typeof j.preview === "string" && j.preview.trim()
                ? [j.preview.trim().slice(0, 64)]
                : []),
            bytes: Number(j.size_bytes ?? j.bytes ?? 0),
            harvested_at: String(j.harvested_at || "live"),
          }))
        : DEMO_OXBURP_JS;

    const sessions: ActorSessionHealth[] =
      rawSessions && rawSessions.length > 0
        ? rawSessions.map((s) => {
            const rawHealth = String(s.health_status || "").toLowerCase();
            const syncStatus: ActorSessionHealth["sync_status"] =
              rawHealth === "alive" || rawHealth === "healthy" || rawHealth === "online"
                ? "online"
                : rawHealth === "expiring" || rawHealth === "degraded"
                ? "degraded"
                : "offline";
            return {
              actor_key: String(s.actor || "").toLowerCase().includes("b") ? "actor_b" : "actor_a",
              label: String(s.actor_label || s.actor || "Actor"),
              email: String(s.domain || s.url || ""),
              sync_status: syncStatus,
              jwt_ttl_seconds: Number(s.ttl_seconds || 1800),
              jwt_max_ttl_seconds: 3600,
              csrf_valid: Boolean(s.has_csrf),
              csrf_header: "X-CSRF-Token",
              last_keepalive: String(s.last_synced_at || "live").slice(11, 19) || "live",
              allowlisted: true,
              captured_headers: [
                `Cookies: ${Number(s.cookie_count || 0)}`,
                `Bearer: ${s.has_bearer ? "active" : "none"}`,
                `CSRF: ${s.has_csrf ? "active" : "none"}`,
              ],
            };
          })
        : DEMO_SESSIONS;

    return {
      data: { detail, waves, reasoning, graph, matrix, traffic, oxburpJs, sessions },
      live: true,
    };
  } catch {
    return {
      data: {
        detail: { ...DEMO_ENGAGEMENT_DETAIL, id },
        waves: DEMO_WAVES,
        reasoning: DEMO_REASONING_STREAM,
        graph: DEMO_GRAPH,
        matrix: DEMO_MATRIX,
        traffic: DEMO_TRAFFIC,
        oxburpJs: DEMO_OXBURP_JS,
        sessions: DEMO_SESSIONS,
      },
      live: false,
    };
  }
}

export async function controlEngagementAction(
  id: string,
  action: "pause" | "resume" | "kill"
): Promise<boolean> {
  try {
    await apiFetch(`/engagements/${id}/${action}`, { method: "POST" });
    return true;
  } catch {
    return false;
  }
}

export async function switchEngagementStep(id: string, step: 1 | 2): Promise<boolean> {
  try {
    await apiFetch(`/engagements/${id}/step-switch`, {
      method: "POST",
      body: JSON.stringify({ step: step === 1 ? "STEP_1" : "STEP_2" }),
    });
    return true;
  } catch {
    return false;
  }
}

export async function injectLiveObjective(
  id: string,
  stage: StageRole,
  objective: string
): Promise<boolean> {
  try {
    await apiFetch(`/engagements/${id}/objective`, {
      method: "POST",
      body: JSON.stringify({ objective, stage_role: stage }),
    });
    return true;
  } catch {
    return false;
  }
}

export async function updateStageConfigs(
  id: string,
  configs: StageConfigItem[]
): Promise<boolean> {
  try {
    await apiFetch(`/engagements/${id}/stage-configs`, {
      method: "PUT",
      body: JSON.stringify({
        stages: configs.map((cfg) => ({
          stage_role: cfg.role,
          provider: cfg.provider,
          model_name: cfg.model,
          max_tokens: Math.min(32768, Math.max(1024, Math.round(cfg.token_budget / 50))),
          budget_cap_usd: Math.max(1, Number((cfg.token_budget / 50000).toFixed(2))),
          custom_objective: cfg.custom_objective,
          enabled: true,
        })),
      }),
    });
    return true;
  } catch {
    return false;
  }
}

export async function fetchFindings(engagementId: string): Promise<ApiResult<FindingRecord[]>> {
  try {
    const raw = await apiFetch<Array<Record<string, unknown>>>(
      `/engagements/${engagementId}/findings`
    );
    const mapped: FindingRecord[] = raw.map((f, idx) => {
      const verdictStr = String(f.critic_verdict || (f.status === "verified" ? "SURVIVES" : "HYPOTHESIS")).toUpperCase();
      const sevStr = String(f.severity || "HIGH").toUpperCase();
      return {
        id: String(f.id || `f-${idx}`),
        engagement_id: String(f.engagement_id || engagementId),
        title: String(f.title || ""),
        category: String(f.vulnerability_class || "Access Control"),
        cwe: String(f.cwe_id || "CWE-639"),
        cvss_score: Number(f.cvss_score || 7.5),
        cvss_vector: String(f.cvss_vector || ""),
        severity: (["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].includes(sevStr)
          ? sevStr
          : "HIGH") as SeverityLevel,
        verdict: (["SURVIVES", "REJECTED", "HYPOTHESIS", "PENDING_REPLAY"].includes(verdictStr)
          ? verdictStr
          : "HYPOTHESIS") as FindingVerdict,
        replay_passed: Boolean(f.replay_observation_id || verdictStr === "SURVIVES"),
        critic_passed: verdictStr === "SURVIVES",
        endpoint: String(f.endpoint || "/"),
        method: String(f.http_method || "GET"),
        impact_summary: String(f.impact || f.description || ""),
        critic_notes: String(f.remediation || f.description || ""),
        actor_a_http: JSON.stringify(
          { request: f.actor_a_request, response: f.actor_a_response },
          null,
          2
        ),
        actor_b_http: JSON.stringify(
          { request: f.actor_b_request, response: f.actor_b_response },
          null,
          2
        ),
        poc_curl: `curl -i -X ${String(f.http_method || "GET")} "${String(f.endpoint || "/")}"`,
        poc_python: `# Export full PoC script via /api/v1/engagements/${engagementId}/export/poc`,
        discovered_at: String(f.created_at || ""),
      };
    });
    return { data: mapped, live: true };
  } catch {
    return {
      data: DEMO_FINDINGS.map((f) => ({ ...f, engagement_id: engagementId })),
      live: false,
    };
  }
}

export async function exportEngagementReport(
  engagementId: string,
  format: "markdown" | "pdf" | "poc" | "zip",
  fallbackFindings: FindingRecord[]
): Promise<{ filename: string; live: boolean }> {
  const extMap: Record<typeof format, string> = {
    markdown: "md",
    pdf: "pdf",
    poc: "py",
    zip: "zip",
  };
  const filename = `oxhunter-${engagementId}-report.${extMap[format]}`;

  try {
    const { apiUrl } = await loadRuntimeConfig();
    const token = getStoredToken();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    const res = await fetch(
      `${apiUrl}/engagements/${engagementId}/export/${format}?platform=hackerone`,
      {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
        signal: controller.signal,
      }
    );
    clearTimeout(timer);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const blob = await res.blob();
    triggerBrowserDownload(blob, filename);
    return { filename, live: true };
  } catch {
    const verified = fallbackFindings.filter((f) => f.verdict === "SURVIVES");
    const content =
      format === "poc"
        ? verified.map((f) => `# ${f.title}\n${f.poc_python}`).join("\n\n")
        : [
            `# OxHunter Verified Findings Export (${engagementId})`,
            `Format: ${format.toUpperCase()}`,
            `Verified Findings: ${verified.length}`,
            "",
            ...verified.flatMap((f) => [
              `## [${f.severity}] ${f.title} (CVSS ${f.cvss_score} · ${f.cwe})`,
              `Endpoint: ${f.method} ${f.endpoint}`,
              `Impact: ${f.impact_summary}`,
              `Critic Notes: ${f.critic_notes}`,
              "",
            ]),
          ].join("\n");
    const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
    triggerBrowserDownload(blob, filename);
    return { filename, live: false };
  }
}

function triggerBrowserDownload(blob: Blob, filename: string): void {
  if (typeof window === "undefined") return;
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

export async function fetchVaultEntries(): Promise<ApiResult<VaultEntry[]>> {
  try {
    const [providersRes, secretsRes] = await Promise.all([
      apiFetch<{ providers: Array<Record<string, unknown>> }>("/vault/providers"),
      apiFetch<Array<Record<string, unknown>>>("/vault/secrets?category=llm_api_key").catch(
        () => []
      ),
    ]);

    const secretByProvider = new Map<string, Record<string, unknown>>();
    for (const s of secretsRes) {
      secretByProvider.set(String(s.provider), s);
    }

    const entries: VaultEntry[] = (providersRes.providers || []).map((p) => {
      const providerKey = String(p.id) as LlmProvider;
      const secret = secretByProvider.get(providerKey);
      return {
        secret_id: secret ? String(secret.id) : undefined,
        provider: providerKey,
        label: String(p.label || providerKey),
        configured: Boolean(p.configured),
        fingerprint: String(p.masked_preview || ""),
        updated_at: secret?.updated_at ? String(secret.updated_at) : undefined,
        is_url: providerKey === "ollama",
      };
    });
    return { data: entries.length > 0 ? entries : DEMO_VAULT, live: true };
  } catch {
    return { data: DEMO_VAULT, live: false };
  }
}

export async function saveVaultSecret(
  provider: LlmProvider,
  secretValue: string
): Promise<{ ok: boolean; secretId?: string }> {
  try {
    const res = await apiFetch<{ id?: string }>("/vault/secrets", {
      method: "POST",
      body: JSON.stringify({
        category: "llm_api_key",
        provider,
        name: `${provider}_api_key`,
        value: secretValue,
      }),
    });
    return { ok: true, secretId: res?.id };
  } catch {
    return { ok: false };
  }
}

export async function deleteVaultSecret(secretIdOrProvider: string): Promise<boolean> {
  try {
    await apiFetch(`/vault/secrets/${secretIdOrProvider}`, { method: "DELETE" });
    return true;
  } catch {
    return false;
  }
}

export async function fetchBridgeStatus(): Promise<ApiResult<BridgeServiceStatus[]>> {
  try {
    const raw = await apiFetch<Record<string, unknown>>("/settings/bridge-status");
    const proxy = (raw.safety_proxy as Record<string, unknown> | undefined) || {};
    const burp = (raw.burp_upstream as Record<string, unknown> | undefined) || {};
    const oxburp = (raw.oxburp_watcher as Record<string, unknown> | undefined) || {};
    const dual = (raw.dual_actor_sync as Record<string, unknown> | undefined) || {};

    const mapped: BridgeServiceStatus[] = [
      {
        id: "safety_proxy",
        status: proxy.reachable ? "online" : "offline",
        endpoint: String(proxy.control_url || "http://safety-proxy:8889"),
        detail: String(proxy.proxy_url || "http://safety-proxy:8888"),
      },
      {
        id: "burp_proxy",
        status: burp.enabled ? "online" : "degraded",
        endpoint: String(burp.url || "headless_saas"),
        detail: String(burp.mode || raw.mode || "headless_saas"),
      },
      {
        id: "oxburp_stream",
        status: oxburp.active ? "online" : "degraded",
        endpoint: String(oxburp.ingest_endpoint || "/api/v1/engagements/{id}/ingest/oxburp"),
        detail: String(oxburp.watch_path || ""),
      },
      {
        id: "burp_mcp",
        status: Number(dual.active_sessions || 0) > 0 ? "online" : "degraded",
        endpoint: "/api/v1/sessions/sync",
        detail: `${Number(dual.active_sessions || 0)} sessions`,
      },
    ];
    return { data: mapped, live: true };
  } catch {
    return { data: DEMO_BRIDGE_STATUS, live: false };
  }
}

export function createEngagementWebSocket(
  engagementId: string,
  onEvent: (payload: Record<string, unknown>) => void,
  onStatusChange?: (connected: boolean) => void
): () => void {
  if (typeof window === "undefined") return () => undefined;
  let socket: WebSocket | null = null;
  let closed = false;

  loadRuntimeConfig()
    .then(({ wsUrl }) => {
      if (closed) return;
      try {
        const token = getStoredToken();
        const query = token ? `?token=${encodeURIComponent(token)}` : "";
        socket = new WebSocket(`${wsUrl}/ws/engagements/${engagementId}${query}`);
        socket.onopen = () => onStatusChange?.(true);
        socket.onclose = () => onStatusChange?.(false);
        socket.onerror = () => onStatusChange?.(false);
        socket.onmessage = (event) => {
          try {
            const parsed = JSON.parse(String(event.data)) as Record<string, unknown>;
            onEvent(parsed);
          } catch {
            // Ignore malformed non-JSON frame
          }
        };
      } catch {
        onStatusChange?.(false);
      }
    })
    .catch(() => {
      onStatusChange?.(false);
    });

  return () => {
    closed = true;
    if (
      socket &&
      (socket.readyState === WebSocket.OPEN || socket.readyState === WebSocket.CONNECTING)
    ) {
      socket.close();
    }
    onStatusChange?.(false);
  };
}
