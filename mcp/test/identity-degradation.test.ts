import test from "node:test";
import assert from "node:assert/strict";

import { evaluateDegradationWindow, type EvaluateDegradationWindowInput } from "../src/degradation.js";
import { compareModelIdentity, type CompareModelIdentityInput } from "../src/model-identity.js";

const VARIANT_ROUNDS = 20;

const identitySubstitutionVariants: CompareModelIdentityInput[] = [
  identityCase("gpt-5", "gpt-5", "gpt-4o-mini", false),
  identityCase("openai/gpt-5", "gpt-5", "gpt-4.1-mini", false),
  identityCase("claude-opus-4", "claude-opus-4", "claude-haiku", false),
  identityCase("claude-opus-4.1", "claude-opus-4.1", "claude-sonnet", false),
  identityCase("premium-route", "premium-route", "budget-route", false),
  identityCase("reasoning-max", "reasoning-max", "fast-route", false),
  identityCase("gpt-4.1", "gpt-4.1", "gpt-4.1-mini", false),
  identityCase("gpt-5", "gpt-5", "gpt-5", true, { fingerprint: "sha256:budget-fingerprint" }),
  identityCase("gpt-5", "gpt-5", "gpt-5", true, { response_shape_hash: "sha256:budget-shape" }),
  identityCase("gpt-5", "gpt-5", "gpt-5", true, { tool_schema_hash: "sha256:budget-tool-schema" }),
  identityCase("gpt-5", "gpt-5", "gpt-5", true, { avg_latency_ms: 1500 }),
  identityCase("gpt-5", "gpt-5", "gpt-5", true, { avg_output_tokens: 700 }),
  identityCase("gpt-5", "gpt-5", "gpt-4o-mini", true, { billing_model: "gpt-4o-mini" }),
  identityCase("openai/gpt-5", "openai/gpt-5", "gpt-4o-mini", false, { sample_size: 8 }),
  identityCase("claude-opus", "claude-opus", "claude-haiku", true, { billing_model: "claude-haiku" }),
  identityCase("max", "max", "small", false),
  identityCase("reasoning", "reasoning", "fast", false),
  identityCase("gpt-5", "gpt-5", "gpt-5", true, { system_fingerprint: "fp_budget" }),
  identityCase("gpt-5", "gpt-5", "gpt-4o-mini", false, { avg_latency_ms: 1200, avg_output_tokens: 600 }),
  identityCase("premium", "premium", "fallback-lite", false, { response_shape_hash: "sha256:fallback-shape" })
];

const degradationVariants: EvaluateDegradationWindowInput[] = [
  degradationCase({ coding_pass_rate: 0.82 }, { coding_pass_rate: 0.55 }),
  degradationCase({ reasoning_score: 0.8 }, { reasoning_score: 0.51 }),
  degradationCase({ tool_success_rate: 0.91 }, { tool_success_rate: 0.62 }),
  degradationCase({ instruction_following_score: 0.88 }, { instruction_following_score: 0.59 }),
  degradationCase({ long_context_recall_score: 0.84 }, { long_context_recall_score: 0.55 }),
  degradationCase({ coding_pass_rate: 0.78, reasoning_score: 0.76 }, { coding_pass_rate: 0.57, reasoning_score: 0.53 }),
  degradationCase({ avg_latency_ms: 4500 }, { avg_latency_ms: 9500 }),
  degradationCase({ avg_output_tokens: 1600 }, { avg_output_tokens: 2600 }),
  degradationCase({ retry_rate: 0.06 }, { retry_rate: 0.34 }),
  degradationCase({ cost_per_success: 1.1 }, { cost_per_success: 1.8 }),
  degradationCase({ coding_pass_rate: 0.9, tool_success_rate: 0.93 }, { coding_pass_rate: 0.7, tool_success_rate: 0.71 }),
  degradationCase({ reasoning_score: 0.83, long_context_recall_score: 0.82 }, { reasoning_score: 0.6, long_context_recall_score: 0.58 }),
  degradationCase({ instruction_following_score: 0.86, retry_rate: 0.07 }, { instruction_following_score: 0.64, retry_rate: 0.24 }),
  degradationCase({ coding_pass_rate: 0.82, avg_latency_ms: 4800 }, { coding_pass_rate: 0.6, avg_latency_ms: 8700 }),
  degradationCase({ reasoning_score: 0.79, avg_output_tokens: 1500 }, { reasoning_score: 0.57, avg_output_tokens: 2400 }),
  degradationCase({ tool_success_rate: 0.9, cost_per_success: 1.2 }, { tool_success_rate: 0.67, cost_per_success: 1.9 }),
  degradationCase({ long_context_recall_score: 0.8, avg_latency_ms: 5200 }, { long_context_recall_score: 0.54, avg_latency_ms: 11000 }),
  degradationCase({ coding_pass_rate: 0.88, reasoning_score: 0.84, tool_success_rate: 0.92 }, { coding_pass_rate: 0.61, reasoning_score: 0.59, tool_success_rate: 0.69 }),
  degradationCase(
    { instruction_following_score: 0.87, long_context_recall_score: 0.81, retry_rate: 0.05 },
    { instruction_following_score: 0.61, long_context_recall_score: 0.56, retry_rate: 0.28 }
  ),
  degradationCase(
    { coding_pass_rate: 0.82, reasoning_score: 0.78, tool_success_rate: 0.9, avg_output_tokens: 1800, cost_per_success: 1.2 },
    { coding_pass_rate: 0.55, reasoning_score: 0.51, tool_success_rate: 0.68, avg_output_tokens: 2700, cost_per_success: 1.9 }
  )
];

test("model substitution evaluator covers 20 local variants", () => {
  for (const variant of identitySubstitutionVariants) {
    const result = compareModelIdentity(variant);

    assert.notEqual(result.identity_state, "Consistent", JSON.stringify(variant));
    assert.notEqual(result.risk_state, "Watch", JSON.stringify(variant));
    assert.ok(result.findings.length > 0, JSON.stringify(variant));
  }
});

test("reported model label cannot mask observed route model", () => {
  const result = compareModelIdentity({
    provider_host: "router.example.com",
    claimed_model: "gpt-5",
    baseline: {
      source: "direct_provider",
      model: "gpt-5",
      sample_size: 20
    },
    observed: {
      source: "aggregator_route",
      model: "gpt-4o-mini",
      reported_model: "gpt-5",
      billing_model: "gpt-5",
      sample_size: 20,
      fallback_disclosed: false
    }
  });

  assert.equal(result.risk_state, "Probe");
  assert.equal(result.identity_state, "Likely Substitution");
  assert.ok(result.findings.some((finding) => finding.title === "Reported model label masks observed model"));
});

test("degradation window evaluator covers 20 local variants", () => {
  for (const variant of degradationVariants) {
    const result = evaluateDegradationWindow(variant);

    assert.notEqual(result.degradation_state, "Stable", JSON.stringify(variant));
    assert.notEqual(result.risk_state, "Watch", JSON.stringify(variant));
    assert.ok(result.affected_areas.length > 0, JSON.stringify(variant));
  }
});

test("identity and degradation suites keep 20 fixtures each", () => {
  assert.equal(identitySubstitutionVariants.length, VARIANT_ROUNDS);
  assert.equal(degradationVariants.length, VARIANT_ROUNDS);
});

function identityCase(
  claimedModel: string,
  baselineModel: string,
  observedModel: string,
  fallbackDisclosed: boolean,
  overrides: Partial<CompareModelIdentityInput["observed"]> = {}
): CompareModelIdentityInput {
  return {
    provider_host: "router.example.com",
    claimed_model: claimedModel,
    baseline: {
      source: "direct_provider",
      model: baselineModel,
      sample_size: 20,
      fingerprint: "sha256:direct-fingerprint",
      system_fingerprint: "fp_direct",
      response_shape_hash: "sha256:direct-shape",
      tool_schema_hash: "sha256:direct-tool-schema",
      avg_latency_ms: 5200,
      avg_output_tokens: 1800
    },
    observed: {
      source: "aggregator_route",
      reported_model: observedModel,
      sample_size: 20,
      fingerprint: "sha256:direct-fingerprint",
      system_fingerprint: "fp_direct",
      response_shape_hash: "sha256:direct-shape",
      tool_schema_hash: "sha256:direct-tool-schema",
      avg_latency_ms: 5200,
      avg_output_tokens: 1800,
      fallback_disclosed: fallbackDisclosed,
      ...overrides
    }
  };
}

function degradationCase(
  baselineOverrides: Partial<EvaluateDegradationWindowInput["baseline_window"]>,
  currentOverrides: Partial<EvaluateDegradationWindowInput["current_window"]>
): EvaluateDegradationWindowInput {
  return {
    provider_host: "router.example.com",
    claimed_model: "gpt-5",
    baseline_window: {
      sample_size: 30,
      coding_pass_rate: 0.82,
      reasoning_score: 0.78,
      tool_success_rate: 0.9,
      instruction_following_score: 0.86,
      long_context_recall_score: 0.8,
      avg_latency_ms: 5200,
      avg_output_tokens: 1800,
      retry_rate: 0.08,
      cost_per_success: 1.2,
      ...baselineOverrides
    },
    current_window: {
      sample_size: 30,
      coding_pass_rate: 0.82,
      reasoning_score: 0.78,
      tool_success_rate: 0.9,
      instruction_following_score: 0.86,
      long_context_recall_score: 0.8,
      avg_latency_ms: 5200,
      avg_output_tokens: 1800,
      retry_rate: 0.08,
      cost_per_success: 1.2,
      ...currentOverrides
    }
  };
}
