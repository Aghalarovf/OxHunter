import type { LlmProvider, StageConfigItem, StageRole } from "./types";

export interface ProviderModelCatalog {
  provider: LlmProvider;
  label: string;
  models: string[];
}

export const PROVIDER_MODELS: ProviderModelCatalog[] = [
  {
    provider: "anthropic",
    label: "Anthropic",
    models: ["claude-sonnet-4-20250514", "claude-3-7-sonnet-latest", "claude-3-5-haiku-latest"],
  },
  {
    provider: "gemini",
    label: "Google Gemini",
    models: ["gemini-2.5-pro", "gemini-2.5-flash", "gemini-2.0-flash"],
  },
  {
    provider: "openai",
    label: "OpenAI",
    models: ["gpt-4.1", "o3-mini", "gpt-4o-mini"],
  },
  {
    provider: "deepseek",
    label: "DeepSeek",
    models: ["deepseek-reasoner", "deepseek-chat"],
  },
  {
    provider: "openrouter",
    label: "OpenRouter",
    models: ["anthropic/claude-3.7-sonnet", "google/gemini-2.5-pro", "qwen/qwen-2.5-coder-32b"],
  },
  {
    provider: "ollama",
    label: "Ollama (Local)",
    models: ["qwen2.5-coder:32b", "deepseek-r1:14b", "llama3.1:8b"],
  },
];

export const STAGE_ROLES_ORDER: StageRole[] = [
  "coordinator",
  "recon",
  "auth_mapper",
  "wave_hunter",
  "replay_validator",
  "critic",
  "reporter",
];

export const DEFAULT_STAGE_CONFIGS: StageConfigItem[] = [
  {
    role: "coordinator",
    provider: "anthropic",
    model: "claude-sonnet-4-20250514",
    token_budget: 250000,
    custom_objective: "",
  },
  {
    role: "recon",
    provider: "gemini",
    model: "gemini-2.5-flash",
    token_budget: 400000,
    custom_objective: "",
  },
  {
    role: "auth_mapper",
    provider: "anthropic",
    model: "claude-sonnet-4-20250514",
    token_budget: 200000,
    custom_objective: "",
  },
  {
    role: "wave_hunter",
    provider: "gemini",
    model: "gemini-2.5-pro",
    token_budget: 600000,
    custom_objective: "",
  },
  {
    role: "replay_validator",
    provider: "openai",
    model: "gpt-4.1",
    token_budget: 250000,
    custom_objective: "",
  },
  {
    role: "critic",
    provider: "anthropic",
    model: "claude-sonnet-4-20250514",
    token_budget: 200000,
    custom_objective: "",
  },
  {
    role: "reporter",
    provider: "gemini",
    model: "gemini-2.5-flash",
    token_budget: 150000,
    custom_objective: "",
  },
];

export const PRESET_STAGE_CONFIGS: Record<"balanced" | "deep_audit" | "local", StageConfigItem[]> = {
  balanced: DEFAULT_STAGE_CONFIGS,
  deep_audit: DEFAULT_STAGE_CONFIGS.map((item) => ({
    ...item,
    provider: item.role === "replay_validator" ? "openai" : "anthropic",
    model: item.role === "replay_validator" ? "o3-mini" : "claude-sonnet-4-20250514",
    token_budget: Math.round(item.token_budget * 1.5),
  })),
  local: DEFAULT_STAGE_CONFIGS.map((item) => ({
    ...item,
    provider: "ollama",
    model: item.role === "critic" || item.role === "coordinator" ? "deepseek-r1:14b" : "qwen2.5-coder:32b",
    token_budget: 500000,
  })),
};
