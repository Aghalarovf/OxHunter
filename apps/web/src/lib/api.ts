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
  GuardrailEvent,
  IngestParseResult,
  LlmProvider,
  MatrixCellStatus,
  OrchestratorChatMessage,
  OrchestratorChatResponse,
  OrchestratorState,
  OrchestratorThreadDetail,
  OrchestratorThreadSummary,
  OxBurpJsEntry,
  ReasoningEvent,
  SeverityLevel,
  StageConfigItem,
  StageRole,
  SurfaceGraphData,
  SurfaceGraphNode,
  TelemetryPoint,
  TrafficRecord,
  VaultEntry,
  WaveWorker,
} from "./types";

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

export class ApiError extends Error {
  status: number;
  detail: string;
  unreachable: boolean;

  constructor(detail: string, status = 0, unreachable = false) {
    super(detail);
    this.name = "ApiError";
    this.status = status;
    this.detail = detail;
    this.unreachable = unreachable;
  }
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
const ACTIVE_ENG_STORAGE_KEY = "oxhunter_active_engagement_id";

export function getStoredActiveEngagementId(): string | null {
  if (typeof window === "undefined") return null;
  try {
    return window.localStorage.getItem(ACTIVE_ENG_STORAGE_KEY);
  } catch {
    return null;
  }
}

export function setStoredActiveEngagementId(id: string): void {
  if (typeof window === "undefined" || !id) return;
  try {
    window.localStorage.setItem(ACTIVE_ENG_STORAGE_KEY, id);
  } catch {
    // Ignore storage write errors
  }
}

export function clearStoredActiveEngagementId(): void {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.removeItem(ACTIVE_ENG_STORAGE_KEY);
  } catch {
    // Ignore storage removal errors
  }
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

function redirectToLoginOnUnauthorized(): void {
  clearAuthSession();
  if (typeof window !== "undefined" && !window.location.pathname.startsWith("/login")) {
    window.location.replace("/login");
  }
}

async function parseErrorDetail(response: Response): Promise<string> {
  try {
    const body = (await response.json()) as Record<string, unknown>;
    if (typeof body.detail === "string" && body.detail.trim()) return body.detail;
    if (typeof body.message === "string" && body.message.trim()) return body.message;
  } catch {
    // Ignore non-JSON error body
  }
  return `HTTP ${response.status}`;
}

async function apiFetch<T>(
  path: string,
  options: RequestInit = {},
  timeoutMs = 8000,
  handleAuthRedirect = true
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

    if (response.status === 401 && handleAuthRedirect) {
      redirectToLoginOnUnauthorized();
      throw new ApiError(await parseErrorDetail(response), 401, false);
    }

    if (!response.ok) {
      throw new ApiError(await parseErrorDetail(response), response.status, false);
    }

    if (response.status === 204) {
      return undefined as T;
    }

    return (await response.json()) as T;
  } catch (err) {
    if (err instanceof ApiError) throw err;
    throw new ApiError(`${apiUrl}`, 0, true);
  } finally {
    clearTimeout(timer);
  }
}

export async function loginOperator(
  email: string,
  password: string
): Promise<AuthResponse> {
  const res = await apiFetch<AuthResponse & { organization?: { name?: string } }>(
    "/auth/login",
    {
      method: "POST",
      body: JSON.stringify({ email, password }),
    },
    8000,
    false
  );
  const mergedUser: AuthUser = {
    ...res.user,
    organization_name: res.organization?.name || res.user.organization_name,
  };
  storeAuthSession(res.access_token, mergedUser);
  return { ...res, user: mergedUser };
}

export async function registerOperator(payload: {
  email: string;
  password: string;
  full_name: string;
  organization_name: string;
}): Promise<AuthResponse> {
  const res = await apiFetch<AuthResponse & { organization?: { name?: string } }>(
    "/auth/register",
    {
      method: "POST",
      body: JSON.stringify(payload),
    },
    8000,
    false
  );
  const mergedUser: AuthUser = {
    ...res.user,
    organization_name: res.organization?.name || payload.organization_name,
  };
  storeAuthSession(res.access_token, mergedUser);
  return { ...res, user: mergedUser };
}

export async function fetchDashboardSummary(refresh = true): Promise<DashboardSummary> {
  const raw = await apiFetch<Record<string, unknown>>(
    `/dashboard/summary?refresh=${refresh ? "true" : "false"}`
  );
  const kpis = (raw.kpis as Record<string, number> | undefined) || {};
  const sevMap = (raw.severity_breakdown as Record<string, number> | undefined) || {};
  const rawEngs = (raw.engagements as Array<Record<string, unknown>> | undefined) || [];
  const rawSeries = (raw.telemetry_series as Array<Record<string, unknown>> | undefined) || [];
  const rawGuardrails =
    (raw.recent_guardrail_events as Array<Record<string, unknown>> | undefined) || [];
  const rawAudit = (raw.recent_audit as Array<Record<string, unknown>> | undefined) || [];
  const rawOrchMsgs =
    (raw.orchestrator_messages as Array<Record<string, unknown>> | undefined) || [];
  const rawOrchThreads =
    (raw.orchestrator_threads as Array<Record<string, unknown>> | undefined) || [];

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
      state: (e.status as OrchestratorState) || "SCOPE_COMPILE",
      active_step: stepStr.includes("2") ? 2 : 1,
      egress_mode: modeStr.includes("burp") ? "burp_live" : "headless_saas",
      coverage: {
        mapped: Number(cov.mapped || 0),
        deep: Number(cov.deep || 0),
        unknown: Number(cov.unknown || 0),
      },
      verified_findings: Number(e.verified_findings || 0),
      critical_count: Number(e.critical_count || 0),
      high_count: Number(e.high_count || 0),
      live_rps: Number(e.live_rps ?? 0),
      max_rps: Number(e.rps_limit || 8),
      token_spend_usd: Number(e.spent_usd || 0),
      tokens_used: Number(e.total_tokens || 0),
      token_budget: Number(e.token_budget_usd || 25) * 100000,
      blocked_events: Number(e.blocked_events || 0),
      active_waves: Number(e.active_waves || 0),
      max_parallel_hunters: Number(e.max_parallel_hunters || 3),
      updated_at: String(e.updated_at || ""),
    };
  });

  const telemetry_series: TelemetryPoint[] = rawSeries.map((pt) => ({
    time: String(pt.label || pt.time || pt.bucket || pt.timestamp || ""),
    allowed_rps: Number(pt.rps ?? pt.allowed_rps ?? 0),
    blocked_events: Number(pt.blocked ?? pt.blocked_events ?? 0),
    latency_ms: Number(pt.latency_ms ?? 0),
  }));

  const recent_guardrail_events: GuardrailEvent[] =
    rawGuardrails.length > 0
      ? rawGuardrails.map((g, idx) => ({
          id: String(g.id || `gr-${idx}`),
          timestamp: String(g.timestamp || g.created_at || "").slice(11, 19) || String(g.timestamp || ""),
          engagement_id: String(g.engagement_id || ""),
          engagement_name: String(g.engagement_name || ""),
          method: String(g.method || "REQ"),
          url: String(g.url || g.path || ""),
          status_code: Number(g.status_code || 403),
          reason: String(g.reason || g.block_reason || "policy_blocked"),
          actor: String(g.actor || g.source || "safety_proxy"),
        }))
      : rawAudit
          .filter((a) => {
            const sev = String(a.severity || "").toLowerCase();
            const act = String(a.action || "").toLowerCase();
            return sev === "warning" || sev === "critical" || act.includes("block") || act.includes("kill");
          })
          .slice(0, 8)
          .map((a, idx) => ({
            id: String(a.id || `audit-${idx}`),
            timestamp: String(a.created_at || "").slice(11, 19) || "",
            engagement_id: String(a.engagement_id || ""),
            engagement_name: String(a.action || ""),
            method: "POLICY",
            url: String(a.message || ""),
            status_code: 403,
            reason: String(a.action || "policy_event"),
            actor: "control-plane",
          }));

  const orchestrator_messages: OrchestratorChatMessage[] = rawOrchMsgs.map((m, idx) => ({
    id: String(m.id || `orch-${idx}`),
    role: m.role === "orchestrator" ? "orchestrator" : "operator",
    message: String(m.message || ""),
    engagement_id: m.engagement_id ? String(m.engagement_id) : null,
    stage_role: (m.stage_role as StageRole) || "coordinator",
    provider: m.provider ? String(m.provider) : null,
    model_name: m.model_name ? String(m.model_name) : null,
    tokens: Number(m.tokens || 0),
    cost_usd: Number(m.cost_usd || 0),
    directive_applied: Boolean(m.directive_applied),
    created_at: m.created_at ? String(m.created_at) : null,
  }));

  const orchestrator_threads: OrchestratorThreadSummary[] = rawOrchThreads.map((th, idx) => ({
    id: String(th.id || `thread-${idx}`),
    title: String(th.title || "Untitled Session"),
    engagement_id: th.engagement_id ? String(th.engagement_id) : null,
    stage_role: (th.stage_role as StageRole) || "coordinator",
    message_count: Number(th.message_count || 0),
    total_tokens: Number(th.total_tokens || 0),
    total_cost_usd: Number(th.total_cost_usd || 0),
    last_message_preview: String(th.last_message_preview || ""),
    created_at: th.created_at ? String(th.created_at) : null,
    updated_at: th.updated_at ? String(th.updated_at) : null,
  }));

  return {
    source_file: raw.source_file ? String(raw.source_file) : "command_center.json",
    generated_at: raw.generated_at ? String(raw.generated_at) : undefined,
    active_hunts: Number(kpis.active_hunts ?? 0),
    running_waves: Number(kpis.running_waves ?? 0),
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
    telemetry_series,
    engagements,
    recent_guardrail_events,
    active_thread_id: raw.active_thread_id ? String(raw.active_thread_id) : null,
    orchestrator_threads,
    orchestrator_messages,
  };
}

export async function createOrchestratorThread(payload?: {
  title?: string;
  engagement_id?: string | null;
  stage_role?: StageRole;
}): Promise<OrchestratorThreadDetail> {
  return apiFetch<OrchestratorThreadDetail>("/dashboard/orchestrator/threads", {
    method: "POST",
    body: JSON.stringify({
      title: payload?.title || undefined,
      engagement_id: payload?.engagement_id || null,
      stage_role: payload?.stage_role || "coordinator",
    }),
  });
}

export async function fetchOrchestratorThread(
  threadId: string
): Promise<OrchestratorThreadDetail> {
  return apiFetch<OrchestratorThreadDetail>(
    `/dashboard/orchestrator/threads/${encodeURIComponent(threadId)}`
  );
}

export async function deleteOrchestratorThread(threadId: string): Promise<void> {
  await apiFetch(`/dashboard/orchestrator/threads/${encodeURIComponent(threadId)}`, {
    method: "DELETE",
  });
}

export async function sendOrchestratorChat(payload: {
  message: string;
  thread_id?: string | null;
  engagement_id?: string | null;
  stage_role?: StageRole;
  inject_as_objective?: boolean;
}): Promise<OrchestratorChatResponse> {
  return apiFetch<OrchestratorChatResponse>(
    "/dashboard/orchestrator/chat",
    {
      method: "POST",
      body: JSON.stringify({
        message: payload.message,
        thread_id: payload.thread_id || null,
        engagement_id: payload.engagement_id || null,
        stage_role: payload.stage_role || "coordinator",
        inject_as_objective: payload.inject_as_objective ?? true,
      }),
    },
    45000
  );
}

export async function streamOrchestratorChat(
  payload: {
    message: string;
    thread_id?: string | null;
    engagement_id?: string | null;
    stage_role?: StageRole;
    inject_as_objective?: boolean;
  },
  callbacks: {
    onMeta?: (meta: {
      thread_id: string;
      operator_message: OrchestratorChatMessage;
      directive_applied: boolean;
      provider?: string | null;
      model_name?: string | null;
    }) => void;
    onDelta?: (text: string) => void;
    onDone?: (done: {
      thread_id: string;
      thread?: OrchestratorThreadDetail | null;
      reply: OrchestratorChatMessage | null;
      directive_applied: boolean;
      llm_status: "ok" | "unconfigured" | "error";
      llm_error?: string | null;
    }) => void;
  }
): Promise<void> {
  const { apiUrl } = await loadRuntimeConfig();
  const token = getStoredToken();
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    Accept: "text/event-stream",
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  let response: Response;
  try {
    response = await fetch(`${apiUrl}/dashboard/orchestrator/chat/stream`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        message: payload.message,
        thread_id: payload.thread_id || null,
        engagement_id: payload.engagement_id || null,
        stage_role: payload.stage_role || "coordinator",
        inject_as_objective: payload.inject_as_objective ?? true,
      }),
    });
  } catch {
    throw new ApiError(apiUrl, 0, true);
  }

  if (response.status === 401) {
    redirectToLoginOnUnauthorized();
    throw new ApiError(await parseErrorDetail(response), 401, false);
  }
  if (!response.ok) {
    throw new ApiError(await parseErrorDetail(response), response.status, false);
  }

  const reader = response.body?.getReader();
  if (!reader) {
    throw new ApiError("Streaming response body unavailable", 0, false);
  }

  const decoder = new TextDecoder();
  let buffer = "";

  const processBlock = (block: string) => {
    const lines = block.split(/\r?\n/);
    let eventName = "message";
    const dataLines: string[] = [];
    for (const line of lines) {
      if (line.startsWith("event:")) {
        eventName = line.slice(6).trim();
      } else if (line.startsWith("data:")) {
        dataLines.push(line.slice(5).trim());
      }
    }
    if (dataLines.length === 0) return;
    try {
      const parsed = JSON.parse(dataLines.join("\n")) as Record<string, unknown>;
      if (eventName === "meta") {
        callbacks.onMeta?.(parsed as Parameters<NonNullable<typeof callbacks.onMeta>>[0]);
      } else if (eventName === "delta" && typeof parsed.text === "string") {
        callbacks.onDelta?.(parsed.text);
      } else if (eventName === "done") {
        callbacks.onDone?.(parsed as Parameters<NonNullable<typeof callbacks.onDone>>[0]);
      }
    } catch {
      // Ignore malformed partial SSE frame
    }
  };

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    const parts = buffer.split(/\r?\n\r?\n/);
    buffer = parts.pop() || "";
    for (const part of parts) {
      if (part.trim()) processBlock(part);
    }
  }
  if (buffer.trim()) {
    processBlock(buffer);
  }
}

export async function parseProgramIngest(payload: {
  name?: string;
  program_source: string;
  raw_text: string;
}): Promise<IngestParseResult> {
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
    engagement_id: res.engagement?.id,
    in_scope_domains: inScope,
    out_of_scope_domains: outScope,
    rules_count: Math.max(0, inScope.length + outScope.length),
    extracted_name: res.engagement?.name,
  };
}

export async function createAndStartEngagement(
  payload: CreateEngagementPayload
): Promise<{ id: string }> {
  const mappedStages = payload.stage_configs.map((cfg) => ({
    stage_role: cfg.role,
    provider: cfg.provider,
    model_name: cfg.model,
    max_tokens: Math.min(32768, Math.max(1024, Math.round(cfg.token_budget / 50))),
    budget_cap_usd: Math.max(1, Number((cfg.token_budget / 50000).toFixed(2))),
    custom_objective: cfg.custom_objective,
    enabled: true,
  }));

  const cleanedScope = payload.in_scope_domains
    .map((d) => d.trim())
    .filter((d) => Boolean(d) && /[a-zA-Z0-9]/.test(d.replace(/^\*\./, "")));
  const firstScope = cleanedScope[0] || "";
  const normalizedTargetUrl = firstScope
    ? /^https?:\/\//i.test(firstScope)
      ? firstScope
      : `https://${firstScope.replace(/^\*\./, "")}`
    : "";

  const baseFields = {
    name: payload.name,
    target_url: normalizedTargetUrl,
    in_scope: cleanedScope,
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
    scan_depth: payload.scan_depth || "standard",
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
        scan_depth: payload.scan_depth || "standard",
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

  await apiFetch(`/engagements/${engagementId}/start`, { method: "POST" });
  setStoredActiveEngagementId(engagementId);
  return { id: engagementId };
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

export interface EngagementMissionBundle {
  detail: EngagementDetail;
  waves: WaveWorker[];
  reasoning: ReasoningEvent[];
  graph: SurfaceGraphData;
  matrix: AuthMatrixRow[];
  traffic: TrafficRecord[];
  oxburpJs: OxBurpJsEntry[];
  sessions: ActorSessionHealth[];
}

export async function fetchEngagementBundle(id: string): Promise<EngagementMissionBundle> {
  const [rawEng, rawGraph, rawMatrix, rawTraffic, rawSessions, rawFindings] = await Promise.all([
    apiFetch<Record<string, unknown>>(`/engagements/${id}`),
    apiFetch<Record<string, unknown>>(`/engagements/${id}/graph`).catch(() => null),
    apiFetch<Record<string, unknown>>(`/engagements/${id}/matrix`).catch(() => null),
    apiFetch<Record<string, unknown>>(`/engagements/${id}/traffic`).catch(() => null),
    apiFetch<Array<Record<string, unknown>>>(`/engagements/${id}/sessions`).catch(() => []),
    apiFetch<Array<Record<string, unknown>>>(`/engagements/${id}/findings`).catch(() => []),
  ]);

  const latestRun = (rawEng.latest_run as Record<string, unknown> | null) || null;
  const rawWaves = (rawEng.wave_jobs as Array<Record<string, unknown>> | undefined) || [];
  const rawStages = (rawEng.stage_configs as Array<Record<string, unknown>> | undefined) || [];
  const rawEvents = (rawEng.recent_events as Array<Record<string, unknown>> | undefined) || [];

  const verifiedFindings = rawFindings.filter(
    (f) => String(f.status || "").toLowerCase() === "verified"
  );
  const criticalCount = verifiedFindings.filter(
    (f) => String(f.severity || "").toLowerCase() === "critical"
  ).length;
  const highCount = verifiedFindings.filter(
    (f) => String(f.severity || "").toLowerCase() === "high"
  ).length;

  const detail: EngagementDetail = {
    id: String(rawEng.id || id),
    slug: String(rawEng.slug || id),
    name: String(rawEng.name || id),
    target_root: String(rawEng.target_url || rawEng.slug || ""),
    program_source: (rawEng.platform as EngagementDetail["program_source"]) || "custom",
    state: (rawEng.status as OrchestratorState) || "SCOPE_COMPILE",
    active_step: String(rawEng.current_step || "STEP_1").includes("2") ? 2 : 1,
    egress_mode: String(rawEng.burp_mode || "").includes("burp") ? "burp_live" : "headless_saas",
    coverage: {
      mapped: Number(rawEng.coverage_mapped || 0),
      deep: Number(rawEng.coverage_deep || 0),
      unknown: Number(rawEng.coverage_unknown || 0),
    },
    verified_findings: verifiedFindings.length,
    critical_count: criticalCount,
    high_count: highCount,
    live_rps: Number(rawEng.live_rps ?? latestRun?.current_rps ?? 0),
    max_rps: Number(rawEng.rps_limit || 8),
    token_spend_usd: Number(rawEng.spent_usd || 0),
    tokens_used: Number(rawEng.total_tokens || 0),
    token_budget: Number(rawEng.token_budget_usd || 25) * 100000,
    blocked_events: Number(rawTraffic?.blocked_count || 0),
    active_waves: rawWaves.filter((w) => String(w.status).toUpperCase() === "RUNNING").length,
    max_parallel_hunters: Number(rawEng.max_parallel_hunters || 3),
    updated_at: String(rawEng.updated_at || ""),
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
    latest_run_error: latestRun?.error_message ? String(latestRun.error_message) : undefined,
    stage_configs: rawStages.map((s) => ({
      role: (s.stage_role as StageRole) || "coordinator",
      provider: (s.provider as LlmProvider) || "anthropic",
      model: String(s.model_name || ""),
      token_budget: Number(s.max_tokens || 4096) * 50,
      custom_objective: String(s.custom_objective || ""),
    })),
  };

  const waves: WaveWorker[] = rawWaves.map((w, idx) => {
    const statusStr = String(w.status || "QUEUED").toUpperCase();
    return {
      id: String(w.id || `w-${idx}`),
      name: String(w.worker_name || `Wave-${idx + 1}`),
      role: (w.stage_role as StageRole) || "wave_hunter",
      status: statusStr as WaveWorker["status"],
      model: String(w.model_name || ""),
      target_surface: String(w.target_path || "/"),
      progress: statusStr === "COMPLETED" ? 100 : statusStr === "RUNNING" ? 50 : 0,
      findings_proposed: Number(w.findings_proposed || 0),
      objective: String(w.summary || w.hunt_kind || ""),
    };
  });

  const reasoning: ReasoningEvent[] = rawEvents.map((ev, idx) => parseReasoningEvent(ev, idx));

  const graphNodesRaw = (rawGraph?.nodes as Array<Record<string, unknown>> | undefined) || [];
  const graphEdgesRaw = (rawGraph?.edges as Array<Record<string, unknown>> | undefined) || [];
  const graph: SurfaceGraphData = {
    source_file: rawGraph?.source_file ? String(rawGraph.source_file) : "attack_surface_graph.json",
    updated_at: rawGraph?.updated_at ? String(rawGraph.updated_at) : undefined,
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
  };

  const matrixRowsRaw = (rawMatrix?.rows as Array<Record<string, unknown>> | undefined) || [];
  const matrix: AuthMatrixRow[] = matrixRowsRaw.map((r, idx) => ({
    id: `m-${idx}`,
    method: String(r.method || "GET"),
    endpoint: String(r.endpoint || r.path || r.node || "/"),
    surface: String(r.surface || r.note || ""),
    unauth: normalizeMatrixStatus(r.unauth),
    actor_a: normalizeMatrixStatus(r.userA ?? r.actor_a),
    actor_b: normalizeMatrixStatus(r.userB ?? r.actor_b),
    depth: "mapped",
    note: r.note ? String(r.note) : undefined,
  }));

  const trafficEventsRaw = (rawTraffic?.events as Array<Record<string, unknown>> | undefined) || [];
  const traffic: TrafficRecord[] = trafficEventsRaw.map((ev, idx) => ({
    id: String(ev.id || `tr-${idx}`),
    timestamp: String(ev.created_at || "").slice(11, 19) || "",
    method: String(ev.method || "GET"),
    url: String(ev.url || ev.path || ""),
    actor: String(ev.source || "sandbox"),
    status_code: Number(ev.status_code || 0),
    latency_ms: Number(ev.elapsed_ms || 0),
    verdict: ev.blocked ? "policy_blocked" : "allowed",
    block_reason: ev.block_reason ? String(ev.block_reason) : undefined,
    source: ev.source === "oxburp" ? "oxburp" : "safety_proxy",
  }));

  const jsRaw = (rawTraffic?.js_files as Array<Record<string, unknown>> | undefined) || [];
  const oxburpJs: OxBurpJsEntry[] = jsRaw.map((j, idx) => ({
    id: `js-${idx}`,
    file_url: String(j.js_name || j.url || j.file_url || j.file || `bundle-${idx}.js`),
    discovered_routes:
      (j.extracted_routes as string[] | undefined) || (j.routes as string[] | undefined) || [],
    hints:
      (j.hints as string[] | undefined) ||
      (typeof j.preview === "string" && j.preview.trim() ? [j.preview.trim().slice(0, 64)] : []),
    bytes: Number(j.size_bytes ?? j.bytes ?? 0),
    harvested_at: String(j.harvested_at || ""),
  }));

  const sessions: ActorSessionHealth[] = (rawSessions || []).map((s) => {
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
      jwt_ttl_seconds: Number(s.ttl_seconds || 0),
      jwt_max_ttl_seconds: 3600,
      csrf_valid: Boolean(s.has_csrf),
      csrf_header: "X-CSRF-Token",
      last_keepalive: String(s.last_synced_at || "").slice(11, 19) || "",
      allowlisted: true,
      captured_headers: [
        `Cookies: ${Number(s.cookie_count || 0)}`,
        `Bearer: ${s.has_bearer ? "active" : "none"}`,
        `CSRF: ${s.has_csrf ? "active" : "none"}`,
      ],
    };
  });

  return { detail, waves, reasoning, graph, matrix, traffic, oxburpJs, sessions };
}

export function parseReasoningEvent(
  ev: Record<string, unknown>,
  idx = 0
): ReasoningEvent {
  const evType = String(ev.type || "event");
  const body = (ev.payload as Record<string, unknown> | undefined) || ev;
  const stage = ((body.stage_role || ev.stage_role) as StageRole) || "coordinator";
  const provider = typeof body.provider === "string" ? body.provider : undefined;
  const model = typeof body.model === "string" ? body.model : undefined;
  const tokens = typeof body.tokens === "number" ? body.tokens : undefined;
  const cost_usd = typeof body.cost_usd === "number" ? body.cost_usd : undefined;
  const exit_code = typeof body.exit_code === "number" ? body.exit_code : undefined;
  const reason = typeof body.reason === "string" && body.reason.trim() ? body.reason.trim() : undefined;
  const errStr = typeof body.error === "string" && body.error.trim() ? body.error.trim() : undefined;

  const rawCmd = body.command || body.argv;
  const command = Array.isArray(rawCmd)
    ? rawCmd.map(String).join(" ")
    : typeof rawCmd === "string"
    ? rawCmd
    : undefined;

  let kind: ReasoningEvent["kind"] = "thought";
  let status: ReasoningEvent["status"] = "ok";
  let message = "";

  if (evType === "agent_thought") {
    kind = "thought";
    message =
      typeof body.thought === "string" && body.thought.trim()
        ? body.thought.trim()
        : typeof body.message === "string"
        ? body.message
        : JSON.stringify(body, null, 2);
  } else if (evType === "state_transition") {
    kind = errStr || body.to === "FAILED" ? "error" : "phase";
    status = errStr || body.to === "FAILED" ? "error" : body.to === "KILLED" ? "blocked" : "ok";
    const fromState = body.from ? String(body.from) : "START";
    const toState = body.to ? String(body.to) : "UNKNOWN";
    const extra = errStr || reason || "";
    message = extra ? `**${fromState} → ${toState}** — ${extra}` : `**${fromState} → ${toState}**`;
  } else if (evType === "coverage_update") {
    kind = "phase";
    const mapped = Number(body.mapped ?? 0);
    const deep = Number(body.deep ?? 0);
    const unknown = Number(body.unknown ?? 0);
    message = `Surface coverage updated: **Mapped ${mapped}** · **Deep ${deep}** · **Unknown ${unknown}**`;
  } else if (evType === "tool_exec" || evType === "tool_result" || command) {
    kind = "tool";
    const blocked = Boolean(body.blocked);
    status = blocked ? "blocked" : exit_code && exit_code !== 0 ? "warning" : "ok";
    const preview =
      typeof body.stdout_preview === "string" && body.stdout_preview.trim()
        ? body.stdout_preview.trim()
        : typeof body.stderr_preview === "string" && body.stderr_preview.trim()
        ? body.stderr_preview.trim()
        : typeof body.summary === "string"
        ? body.summary
        : "";
    message = preview || (command ? `Executed \`${command}\`` : "Sandbox tool execution completed.");
  } else if (evType === "wave_update") {
    kind = "tool";
    const wName = String(body.worker_name || "wave-hunter");
    const wStatus = String(body.status || "RUNNING");
    const wPath = String(body.target_path || "/");
    const wSummary = typeof body.summary === "string" ? ` — ${body.summary}` : "";
    status = wStatus === "KILLED" ? "blocked" : wStatus === "FAILED" ? "error" : "ok";
    message = `**${wName}** (\`${wStatus}\`) on \`${wPath}\`${wSummary}`;
  } else if (evType === "objective_injected") {
    kind = "objective";
    message = String(body.objective || body.message || "");
  } else if (evType === "finding_verified") {
    kind = "finding";
    status = "verified";
    message = String(body.title || body.summary || body.message || "Verified finding promoted (SURVIVES)");
  } else if (evType === "kill_switch") {
    kind = "guardrail";
    status = "blocked";
    message = `**Emergency Kill-Switch:** ${reason || "Engagement terminated immediately."}`;
  } else if (evType === "telemetry") {
    kind = "phase";
    const st = String(body.status || "updated");
    const vf = body.verified_findings !== undefined ? Number(body.verified_findings) : undefined;
    const ep = body.discovered_endpoints !== undefined ? Number(body.discovered_endpoints) : undefined;
    const parts = [`Status: **${st}**`];
    if (ep !== undefined) parts.push(`Discovered endpoints: **${ep}**`);
    if (vf !== undefined) parts.push(`Verified findings: **${vf}**`);
    message = parts.join(" · ");
  } else {
    message =
      typeof body.message === "string"
        ? body.message
        : typeof body.summary === "string"
        ? body.summary
        : typeof ev.message === "string"
        ? ev.message
        : JSON.stringify(body, null, 2);
  }

  const tsRaw = String(ev.timestamp || "");
  const timestamp = tsRaw.length >= 19 ? tsRaw.slice(11, 19) : tsRaw || new Date().toLocaleTimeString();

  return {
    id: String(ev.event_id || ev.id || `ev-${idx}-${Date.now()}`),
    timestamp,
    agent: String(body.worker_name || body.agent || (evType === "agent_thought" ? stage : evType)),
    stage,
    kind,
    event_type: evType,
    tool_name: command ? command.split(" ")[0] : evType !== "agent_thought" ? evType : undefined,
    provider,
    model,
    tokens,
    cost_usd,
    command,
    exit_code,
    reason: errStr || reason,
    message,
    raw_json: JSON.stringify(body, null, 2),
    status,
  };
}

export async function controlEngagementAction(
  id: string,
  action: "pause" | "resume" | "kill"
): Promise<void> {
  await apiFetch(`/engagements/${id}/${action}`, { method: "POST" });
}

export async function deleteEngagement(id: string): Promise<void> {
  await apiFetch(`/engagements/${encodeURIComponent(id)}`, { method: "DELETE" });
  if (getStoredActiveEngagementId() === id) {
    clearStoredActiveEngagementId();
  }
}

export async function rerunEngagement(
  id: string
): Promise<{
  engagement_id: string;
  cloned_from_id?: string;
  name?: string;
  resumed_from: string;
  state: OrchestratorState;
}> {
  const res = await apiFetch<{
    engagement_id: string;
    cloned_from_id?: string;
    name?: string;
    resumed_from: string;
    state: OrchestratorState;
  }>(`/engagements/${encodeURIComponent(id)}/rerun`, { method: "POST" });
  if (res?.engagement_id) {
    setStoredActiveEngagementId(res.engagement_id);
  }
  return res;
}

export async function switchEngagementStep(id: string, step: 1 | 2): Promise<void> {
  await apiFetch(`/engagements/${id}/step-switch`, {
    method: "POST",
    body: JSON.stringify({ step: step === 1 ? "STEP_1" : "STEP_2" }),
  });
}

export async function injectLiveObjective(
  id: string,
  stage: StageRole,
  objective: string
): Promise<void> {
  await apiFetch(`/engagements/${id}/objective`, {
    method: "POST",
    body: JSON.stringify({ objective, stage_role: stage }),
  });
}

export async function updateStageConfigs(
  id: string,
  configs: StageConfigItem[]
): Promise<void> {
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
}

export async function fetchFindings(engagementId: string): Promise<FindingRecord[]> {
  const raw = await apiFetch<Array<Record<string, unknown>>>(
    `/engagements/${engagementId}/findings`
  );
  return raw.map((f, idx) => {
    const verdictStr = String(
      f.critic_verdict || (f.status === "verified" ? "SURVIVES" : "HYPOTHESIS")
    ).toUpperCase();
    const sevStr = String(f.severity || "HIGH").toUpperCase();
    return {
      id: String(f.id || `f-${idx}`),
      engagement_id: String(f.engagement_id || engagementId),
      title: String(f.title || ""),
      category: String(f.vulnerability_class || ""),
      cwe: String(f.cwe_id || ""),
      cvss_score: Number(f.cvss_score || 0),
      cvss_vector: String(f.cvss_vector || ""),
      severity: (["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].includes(sevStr)
        ? sevStr
        : "INFO") as SeverityLevel,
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
      poc_python: `# Export full PoC script via GET /api/v1/engagements/${engagementId}/export/poc`,
      discovered_at: String(f.created_at || ""),
    };
  });
}

export async function exportEngagementReport(
  engagementId: string,
  format: "markdown" | "pdf" | "poc" | "zip"
): Promise<{ filename: string }> {
  const extMap: Record<typeof format, string> = {
    markdown: "md",
    pdf: "pdf",
    poc: "py",
    zip: "zip",
  };
  const filename = `oxhunter-${engagementId}-report.${extMap[format]}`;

  const { apiUrl } = await loadRuntimeConfig();
  const token = getStoredToken();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 15000);
  try {
    const res = await fetch(
      `${apiUrl}/engagements/${engagementId}/export/${format}?platform=hackerone`,
      {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
        signal: controller.signal,
      }
    );
    if (res.status === 401) {
      redirectToLoginOnUnauthorized();
      throw new ApiError(await parseErrorDetail(res), 401, false);
    }
    if (!res.ok) {
      throw new ApiError(await parseErrorDetail(res), res.status, false);
    }
    const blob = await res.blob();
    triggerBrowserDownload(blob, filename);
    return { filename };
  } catch (err) {
    if (err instanceof ApiError) throw err;
    throw new ApiError(apiUrl, 0, true);
  } finally {
    clearTimeout(timer);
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

export async function fetchVaultEntries(): Promise<VaultEntry[]> {
  const [providersRes, secretsRes] = await Promise.all([
    apiFetch<{ providers: Array<Record<string, unknown>> }>("/vault/providers"),
    apiFetch<Array<Record<string, unknown>>>("/vault/secrets?category=llm_api_key").catch(() => []),
  ]);

  const secretByProvider = new Map<string, Record<string, unknown>>();
  for (const s of secretsRes) {
    secretByProvider.set(String(s.provider), s);
  }

  return (providersRes.providers || []).map((p) => {
    const providerKey = String(p.id) as LlmProvider;
    const secret = secretByProvider.get(providerKey);
    const defaultModel = String(p.default_model || "");
    const selectedModel = String(p.selected_model || defaultModel);
    const models = Array.isArray(p.models) ? p.models.map(String) : defaultModel ? [defaultModel] : [];
    return {
      secret_id: secret ? String(secret.id) : undefined,
      provider: providerKey,
      label: String(p.label || providerKey),
      configured: Boolean(p.configured),
      fingerprint: String(p.masked_preview || ""),
      selected_model: selectedModel,
      default_model: defaultModel,
      models,
      updated_at: secret?.updated_at ? String(secret.updated_at) : undefined,
      is_url: providerKey === "ollama",
    };
  });
}

export async function saveVaultSecret(
  provider: LlmProvider,
  secretValue: string,
  selectedModel?: string
): Promise<{ secretId?: string }> {
  const res = await apiFetch<{ id?: string }>("/vault/secrets", {
    method: "POST",
    body: JSON.stringify({
      category: "llm_api_key",
      provider,
      name: `${provider}_api_key`,
      value: secretValue,
      metadata: selectedModel ? { selected_model: selectedModel } : {},
    }),
  });
  return { secretId: res?.id };
}

export async function saveVaultProviderModel(
  provider: LlmProvider,
  model: string
): Promise<{ provider: string; selected_model: string }> {
  return apiFetch<{ provider: string; selected_model: string }>(
    `/vault/providers/${encodeURIComponent(provider)}/model`,
    {
      method: "PUT",
      body: JSON.stringify({ model }),
    }
  );
}

export async function deleteVaultSecret(secretId: string): Promise<void> {
  await apiFetch(`/vault/secrets/${secretId}`, { method: "DELETE" });
}

export async function fetchBridgeStatus(): Promise<BridgeServiceStatus[]> {
  const raw = await apiFetch<Record<string, unknown>>("/settings/bridge-status");
  const proxy = (raw.safety_proxy as Record<string, unknown> | undefined) || {};
  const sandbox = (raw.sandbox_executor as Record<string, unknown> | undefined) || {};
  const burp = (raw.burp_upstream as Record<string, unknown> | undefined) || {};
  const oxburp = (raw.oxburp_watcher as Record<string, unknown> | undefined) || {};
  const dual = (raw.dual_actor_sync as Record<string, unknown> | undefined) || {};

  const rawTools = (sandbox.tools as Record<string, unknown> | undefined) || {};
  const parsedTools: Record<string, boolean> = {};
  for (const [k, v] of Object.entries(rawTools)) {
    parsedTools[k] = Boolean(v);
  }

  return [
    {
      id: "sandbox_executor",
      status: sandbox.reachable ? "online" : "offline",
      endpoint: String(sandbox.url || sandbox.executor_url || "http://verumx-runner:9000"),
      detail: String(sandbox.status || (sandbox.reachable ? "ok" : "unreachable")),
      tools: Object.keys(parsedTools).length > 0 ? parsedTools : undefined,
    },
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
      detail: `${Number(dual.active_sessions || 0)}`,
    },
  ];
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

export interface BrowserFrame {
  frame_id: string;
  engagement_id: string;
  url: string;
  requested_url?: string;
  title?: string;
  status_code?: number;
  worker_name: string;
  action: string;
  forms_count?: number;
  xhr_count?: number;
  timestamp: string;
  image_url: string;
}

export async function getBrowserFrames(engagementId: string): Promise<BrowserFrame[]> {
  const res = await apiFetch<{ engagement_id: string; frames: BrowserFrame[] }>(
    `/engagements/${encodeURIComponent(engagementId)}/browser/frames`
  );
  return Array.isArray(res?.frames) ? res.frames : [];
}

export async function navigateLiveBrowser(
  engagementId: string,
  url: string
): Promise<BrowserFrame> {
  const res = await apiFetch<{ ok: boolean; frame: BrowserFrame }>(
    `/engagements/${encodeURIComponent(engagementId)}/browser/navigate`,
    {
      method: "POST",
      body: JSON.stringify({ url }),
    }
  );
  return res.frame;
}

export async function fetchBrowserFrameBlobUrl(
  engagementId: string,
  frameId: string
): Promise<string> {
  const { apiUrl } = await loadRuntimeConfig();
  const token = getStoredToken();
  const headers: Record<string, string> = {};
  if (token) headers["Authorization"] = `Bearer ${token}`;
  const resp = await fetch(
    `${apiUrl}/engagements/${encodeURIComponent(engagementId)}/browser/frames/${encodeURIComponent(frameId)}`,
    { headers }
  );
  if (!resp.ok) {
    throw new Error(`HTTP ${resp.status}`);
  }
  const blob = await resp.blob();
  return URL.createObjectURL(blob);
}
