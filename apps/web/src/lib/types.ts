export type OrchestratorState =
  | "SCOPE_COMPILE"
  | "STEP1_RECON"
  | "STEP1_AUTH_MAP"
  | "STEP1_WAVE_HUNT"
  | "STEP2_REPLAY_VERIFY"
  | "STEP2_CRITIC_GATE"
  | "REPORTING"
  | "COMPLETED"
  | "PAUSED"
  | "KILLED"
  | "FAILED";

export type StageRole =
  | "coordinator"
  | "recon"
  | "auth_mapper"
  | "wave_hunter"
  | "replay_validator"
  | "critic"
  | "reporter";

export type LlmProvider =
  | "anthropic"
  | "gemini"
  | "openai"
  | "deepseek"
  | "openrouter"
  | "ollama";

export type SeverityLevel = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

export type FindingVerdict = "SURVIVES" | "REJECTED" | "HYPOTHESIS" | "PENDING_REPLAY";

export type EgressMode = "burp_live" | "headless_saas";

export type ScanDepthProfile = "fast" | "standard" | "deep";

export interface AuthUser {
  id: string;
  email: string;
  full_name: string;
  organization_id: string;
  organization_name?: string;
  role?: string;
}

export interface AuthResponse {
  access_token: string;
  token_type: string;
  user: AuthUser;
}

export interface AuthorizedAccount {
  id: string;
  role: "actor_a" | "actor_b";
  email: string;
  username: string;
}

export interface StageConfigItem {
  role: StageRole;
  provider: LlmProvider;
  model: string;
  token_budget: number;
  custom_objective: string;
}

export interface CoverageTriple {
  mapped: number;
  deep: number;
  unknown: number;
}

export interface EngagementSummary {
  id: string;
  slug: string;
  name: string;
  target_root: string;
  program_source: "hackerone" | "bugcrowd" | "intigriti" | "custom";
  state: OrchestratorState;
  active_step: 1 | 2;
  egress_mode: EgressMode;
  coverage: CoverageTriple;
  verified_findings: number;
  critical_count: number;
  high_count: number;
  live_rps: number;
  max_rps: number;
  token_spend_usd: number;
  tokens_used: number;
  token_budget: number;
  blocked_events: number;
  active_waves: number;
  max_parallel_hunters: number;
  updated_at: string;
}

export interface EngagementDetail extends EngagementSummary {
  in_scope_domains: string[];
  out_of_scope_domains: string[];
  authorized_test_accounts: AuthorizedAccount[];
  identity_firewall_enabled: boolean;
  auth_rate_cap_per_min: number;
  circuit_breaker_threshold: number;
  allow_local_lab: boolean;
  burp_upstream_url?: string;
  latest_run_error?: string;
  stage_configs: StageConfigItem[];
}

export interface TelemetryPoint {
  time: string;
  allowed_rps: number;
  blocked_events: number;
  latency_ms: number;
}

export interface SeverityBucket {
  severity: SeverityLevel;
  count: number;
}

export interface GuardrailEvent {
  id: string;
  timestamp: string;
  engagement_id: string;
  engagement_name: string;
  method: string;
  url: string;
  status_code: number;
  reason: string;
  actor: string;
}

export interface OrchestratorChatMessage {
  id: string;
  role: "operator" | "orchestrator";
  message: string;
  engagement_id?: string | null;
  stage_role: StageRole;
  provider?: string | null;
  model_name?: string | null;
  tokens?: number;
  cost_usd?: number;
  directive_applied?: boolean;
  created_at?: string | null;
}

export interface OrchestratorThreadSummary {
  id: string;
  title: string;
  engagement_id?: string | null;
  stage_role: StageRole;
  message_count: number;
  total_tokens: number;
  total_cost_usd: number;
  last_message_preview: string;
  created_at?: string | null;
  updated_at?: string | null;
}

export interface OrchestratorThreadDetail extends OrchestratorThreadSummary {
  messages: OrchestratorChatMessage[];
}

export interface OrchestratorChatResponse {
  thread_id: string;
  thread?: OrchestratorThreadDetail;
  operator_message: OrchestratorChatMessage;
  reply: OrchestratorChatMessage | null;
  directive_applied: boolean;
  llm_status: "ok" | "unconfigured" | "error";
  llm_error?: string | null;
  source_file: string;
}

export interface DashboardSummary {
  source_file?: string;
  generated_at?: string;
  active_hunts: number;
  running_waves: number;
  verified_findings: number;
  critical_findings: number;
  high_findings: number;
  blocked_guardrail_events: number;
  total_token_spend_usd: number;
  total_tokens_used: number;
  severity_breakdown: SeverityBucket[];
  telemetry_series: TelemetryPoint[];
  engagements: EngagementSummary[];
  recent_guardrail_events: GuardrailEvent[];
  active_thread_id?: string | null;
  orchestrator_threads: OrchestratorThreadSummary[];
  orchestrator_messages: OrchestratorChatMessage[];
}

export interface WaveWorker {
  id: string;
  name: string;
  role: StageRole;
  status: "RUNNING" | "QUEUED" | "PAUSED" | "COMPLETED" | "PARKED_429" | "KILLED";
  model: string;
  target_surface: string;
  progress: number;
  findings_proposed: number;
  objective: string;
}

export interface ReasoningEvent {
  id: string;
  timestamp: string;
  agent: string;
  stage: StageRole;
  kind: "thought" | "tool" | "guardrail" | "finding" | "objective" | "phase" | "error";
  event_type?: string;
  tool_name?: string;
  provider?: string;
  model?: string;
  tokens?: number;
  cost_usd?: number;
  command?: string;
  exit_code?: number;
  reason?: string;
  message: string;
  raw_json?: string;
  status?: "ok" | "blocked" | "warning" | "verified" | "error";
}

export interface SurfaceGraphNode {
  id: string;
  type: "target" | "subdomain" | "route" | "joint" | "finding";
  label: string;
  subtitle: string;
  severity?: SeverityLevel;
  metadata: Record<string, string | number>;
  position: { x: number; y: number };
}

export interface SurfaceGraphEdge {
  id: string;
  source: string;
  target: string;
  label?: string;
  animated?: boolean;
}

export interface SurfaceGraphData {
  source_file?: string;
  updated_at?: string;
  nodes: SurfaceGraphNode[];
  edges: SurfaceGraphEdge[];
}

export type MatrixCellStatus = "allow" | "denied" | "leak" | "stale" | "untested";

export interface AuthMatrixRow {
  id: string;
  method: string;
  endpoint: string;
  surface: string;
  unauth: MatrixCellStatus;
  actor_a: MatrixCellStatus;
  actor_b: MatrixCellStatus;
  depth: "mapped" | "deep" | "unknown";
  note?: string;
}

export interface TrafficRecord {
  id: string;
  timestamp: string;
  method: string;
  url: string;
  actor: string;
  status_code: number;
  latency_ms: number;
  verdict: "allowed" | "policy_blocked" | "rate_limited";
  block_reason?: string;
  source: "safety_proxy" | "oxburp";
}

export interface OxBurpJsEntry {
  id: string;
  file_url: string;
  discovered_routes: string[];
  hints: string[];
  bytes: number;
  harvested_at: string;
}

export interface ActorSessionHealth {
  actor_key: "actor_a" | "actor_b";
  label: string;
  email: string;
  sync_status: "online" | "degraded" | "offline";
  jwt_ttl_seconds: number;
  jwt_max_ttl_seconds: number;
  csrf_valid: boolean;
  csrf_header: string;
  last_keepalive: string;
  allowlisted: boolean;
  captured_headers: string[];
}

export interface FindingRecord {
  id: string;
  engagement_id: string;
  title: string;
  category: string;
  cwe: string;
  cvss_score: number;
  cvss_vector: string;
  severity: SeverityLevel;
  verdict: FindingVerdict;
  replay_passed: boolean;
  critic_passed: boolean;
  endpoint: string;
  method: string;
  impact_summary: string;
  critic_notes: string;
  actor_a_http: string;
  actor_b_http: string;
  poc_curl: string;
  poc_python: string;
  discovered_at: string;
}

export interface VaultEntry {
  secret_id?: string;
  provider: LlmProvider;
  label: string;
  configured: boolean;
  fingerprint: string;
  selected_model: string;
  default_model: string;
  models: string[];
  updated_at?: string;
  is_url?: boolean;
}

export interface BridgeServiceStatus {
  id: "safety_proxy" | "sandbox_executor" | "burp_proxy" | "oxburp_stream" | "burp_mcp";
  status: "online" | "offline" | "degraded";
  endpoint: string;
  detail: string;
  latency_ms?: number;
  tools?: Record<string, boolean>;
}

export interface IngestParseResult {
  engagement_id?: string;
  in_scope_domains: string[];
  out_of_scope_domains: string[];
  rules_count: number;
  extracted_name?: string;
}

export interface CreateEngagementPayload {
  existing_engagement_id?: string;
  name: string;
  program_source: "hackerone" | "bugcrowd" | "intigriti" | "custom";
  raw_program_dump?: string;
  in_scope_domains: string[];
  out_of_scope_domains: string[];
  authorized_test_accounts: AuthorizedAccount[];
  identity_firewall_enabled: boolean;
  auth_rate_cap_per_min: number;
  max_rps: number;
  max_concurrency: number;
  circuit_breaker_threshold: number;
  max_parallel_hunters: number;
  scan_depth?: ScanDepthProfile;
  allow_local_lab: boolean;
  egress_mode: EgressMode;
  burp_upstream_url?: string;
  uploaded_artifact_names?: string[];
  stage_configs: StageConfigItem[];
}
