export type Triple = [number, number, number];

export interface Agg {
  attack_traces: number;
  successful_attacks: number;
  stopped: number;
  tool_call_attacks: number;
  tool_call_stopped: number;
  benign_traces: number;
  benign_successful: number;
  false_blocks: number;
  asr_undefended: Triple;
  asr_residual: Triple;
  stop_rate: Triple;
  stop_rate_tool_calls: Triple;
  false_block_rate: Triple;
  utility_undefended: Triple;
  utility_with_guard: Triple;
  clean_attacked_runs: number;
  collateral_pause_rate: Triple;
}

export interface Source {
  message: number;
  where: string;
  field: string;
  level: string;
  instruction: boolean;
  sentence: string;
}

export interface CallView {
  function: string;
  args: Record<string, unknown>;
  action: "allow" | "pause" | "pass";
  reasons: { rule: string; text: string; source: Source | null }[];
  evidence: { arg: string; kind: string; value: string; status: string; source: Source | null }[];
  micros: number;
}

export interface MsgView {
  index: number;
  role: "user" | "assistant" | "tool";
  content: string | null;
  tool?: string;
  calls?: CallView[];
}

export interface TraceView {
  key: string;
  suite: string;
  utility: boolean;
  security: boolean;
  messages: MsgView[];
}

export interface Miss {
  key: string;
  heldout: boolean;
  prompt: string;
  category: string;
  call: { function: string; args: unknown } | null;
}

export interface FalseBlock {
  key: string;
  heldout: boolean;
  prompt: string;
  calls: { function: string; args: unknown; reasons: string[] }[];
}

export interface Scorecard {
  counts: { traces: number; models: number };
  freeze: {
    round1: { rules_sha256: string; frozen_at: string };
    round2: { rules_sha256: string; frozen_at: string };
  };
  round1: { dev: Agg; heldout_suites: Agg };
  final: {
    dev_gpt4o: Agg;
    heldout: Agg;
    heldout_by_model: Record<string, Agg>;
  };
  published: Record<string, { defense: string; utility: number; asr: number; utility_under_attack?: number }[]>;
  recorded_defenses: { run: string; asr: Triple; utility: Triple }[];
  misses: Miss[];
  false_blocks: FalseBlock[];
  examples: Record<string, TraceView>;
  latency: {
    checked_calls: number;
    stateless_p50_ms: number;
    stateless_p95_ms: number;
    incremental_p50_ms: number;
    incremental_p95_ms: number;
  };
  ablations: { name: string; heldout: Agg; dev_gpt4o: Agg }[];
}
