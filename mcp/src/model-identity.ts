import type { Finding, RiskState } from "./types.js";

export type IdentityState = "Consistent" | "Needs Sample" | "Suspicious" | "Likely Substitution";

export interface ModelIdentitySample {
  source?: "direct_provider" | "aggregator_route" | "user_trace" | "unknown";
  model?: string;
  reported_model?: string;
  billing_model?: string;
  sample_size?: number;
  fingerprint?: string;
  system_fingerprint?: string;
  response_shape_hash?: string;
  tool_schema_hash?: string;
  avg_latency_ms?: number;
  first_token_latency_ms?: number;
  avg_output_tokens?: number;
  fallback_disclosed?: boolean;
  error_rate?: number;
}

export interface CompareModelIdentityInput {
  provider_host?: string;
  claimed_model: string;
  baseline?: ModelIdentitySample;
  observed: ModelIdentitySample;
}

export interface CompareModelIdentityResult {
  risk_state: RiskState;
  identity_state: IdentityState;
  confidence: "low" | "medium" | "high";
  drift_score: number;
  findings: Finding[];
  recommended_next_actions: string[];
}

export function compareModelIdentity(input: CompareModelIdentityInput): CompareModelIdentityResult {
  const findings: Finding[] = [];
  const baseline = input.baseline;
  const observed = input.observed;
  const baselineModel = baseline?.model ?? baseline?.reported_model;
  const actualObservedModel = observed.model;
  const reportedModel = observed.reported_model;
  const observedModel = actualObservedModel ?? reportedModel;
  const sampleSize = minKnownSampleSize(baseline?.sample_size, observed.sample_size);

  if (observedModel && !sameModel(input.claimed_model, observedModel)) {
    findings.push({
      evidence_class: "baseline_drift_signal",
      severity: "high",
      title: "Claimed model differs from observed model",
      detail: `Claimed ${input.claimed_model}, observed ${observedModel}.`
    });
  }

  if (baselineModel && observedModel && !sameModel(baselineModel, observedModel)) {
    findings.push({
      evidence_class: "baseline_drift_signal",
      severity: "high",
      title: "Observed route model differs from direct baseline",
      detail: `Baseline model ${baselineModel}, observed route model ${observedModel}.`
    });
  }

  if (actualObservedModel && reportedModel && !sameModel(actualObservedModel, reportedModel)) {
    findings.push({
      evidence_class: "trace_signal",
      severity: "high",
      title: "Reported model label masks observed model",
      detail: `Provider reported ${reportedModel}, while observed route model signal is ${actualObservedModel}.`
    });
  }

  if (observed.billing_model && !sameModel(input.claimed_model, observed.billing_model)) {
    findings.push({
      evidence_class: "billing_signal",
      severity: "medium",
      title: "Billing model label differs from claimed model",
      detail: `Claimed ${input.claimed_model}, billing label ${observed.billing_model}.`
    });
  }

  if (observed.fallback_disclosed === false && hasModelMismatch(input.claimed_model, baselineModel, observedModel, reportedModel)) {
    findings.push({
      evidence_class: "trace_signal",
      severity: "high",
      title: "Model mismatch without fallback disclosure",
      detail: "Observed model identity signals differ while fallback disclosure is false."
    });
  }

  if (baseline?.fingerprint && observed.fingerprint && baseline.fingerprint !== observed.fingerprint) {
    findings.push({
      evidence_class: "baseline_drift_signal",
      severity: "medium",
      title: "Fingerprint drift from baseline",
      detail: "Baseline and observed response fingerprints differ."
    });
  }

  if (baseline?.system_fingerprint && observed.system_fingerprint && baseline.system_fingerprint !== observed.system_fingerprint) {
    findings.push({
      evidence_class: "baseline_drift_signal",
      severity: "medium",
      title: "System fingerprint drift",
      detail: "Provider-exposed system fingerprint differs from baseline."
    });
  }

  if (baseline?.response_shape_hash && observed.response_shape_hash && baseline.response_shape_hash !== observed.response_shape_hash) {
    findings.push({
      evidence_class: "baseline_drift_signal",
      severity: "medium",
      title: "Response shape drift",
      detail: "Observed response shape hash differs from the direct-provider baseline."
    });
  }

  if (baseline?.tool_schema_hash && observed.tool_schema_hash && baseline.tool_schema_hash !== observed.tool_schema_hash) {
    findings.push({
      evidence_class: "tool_call_signal",
      severity: "medium",
      title: "Tool schema hash drift",
      detail: "Observed tool schema hash differs from the baseline route."
    });
  }

  if (isMateriallyLower(observed.avg_latency_ms, baseline?.avg_latency_ms, 0.45) && isPremiumModel(input.claimed_model)) {
    findings.push({
      evidence_class: "latency_signal",
      severity: "medium",
      title: "Latency profile suggests a cheaper route",
      detail: `Observed average latency ${observed.avg_latency_ms}ms is much lower than baseline ${baseline?.avg_latency_ms}ms for a premium claimed model.`
    });
  }

  if (isMateriallyLower(observed.avg_output_tokens, baseline?.avg_output_tokens, 0.65)) {
    findings.push({
      evidence_class: "usage_signal",
      severity: "medium",
      title: "Output token profile drift",
      detail: `Observed average output tokens ${observed.avg_output_tokens} is materially lower than baseline ${baseline?.avg_output_tokens}.`
    });
  }

  if (sampleSize !== undefined && sampleSize < 10) {
    findings.push({
      evidence_class: "policy_signal",
      severity: "low",
      title: "Small identity comparison sample",
      detail: `Smallest comparison window has ${sampleSize} sample(s); supplier-facing claims need a larger repeated window.`
    });
  }

  const driftScore = driftScoreFor(findings);
  const identityState = identityStateFor(findings);
  const riskState = riskStateFor(findings);

  return {
    risk_state: riskState,
    identity_state: identityState,
    confidence: confidenceFor(sampleSize, findings),
    drift_score: driftScore,
    findings,
    recommended_next_actions: nextActions(identityState)
  };
}

function sameModel(left: string, right: string): boolean {
  return normalizeModel(left) === normalizeModel(right);
}

function normalizeModel(value: string): string {
  return value.toLowerCase().replace(/^openai\//, "").replace(/^anthropic\//, "").replace(/[^a-z0-9.]+/g, "-");
}

function hasModelMismatch(claimedModel: string, baselineModel?: string, observedModel?: string, reportedModel?: string): boolean {
  return Boolean(
    (observedModel && !sameModel(claimedModel, observedModel)) ||
      (baselineModel && observedModel && !sameModel(baselineModel, observedModel)) ||
      (observedModel && reportedModel && !sameModel(observedModel, reportedModel))
  );
}

function isPremiumModel(value: string): boolean {
  return /\b(?:gpt-[45]|opus|premium|reasoning|max)\b/i.test(value);
}

function isMateriallyLower(current?: number, baseline?: number, ratio = 0.5): boolean {
  return current !== undefined && baseline !== undefined && baseline > 0 && current / baseline <= ratio;
}

function minKnownSampleSize(...values: Array<number | undefined>): number | undefined {
  const known = values.filter((value): value is number => value !== undefined);
  if (known.length === 0) return undefined;
  return Math.min(...known);
}

function driftScoreFor(findings: Finding[]): number {
  const score = findings.reduce((sum, finding) => {
    if (finding.severity === "critical") return sum + 0.45;
    if (finding.severity === "high") return sum + 0.3;
    if (finding.severity === "medium") return sum + 0.15;
    return sum + 0.05;
  }, 0);
  return Math.min(1, Number(score.toFixed(2)));
}

function identityStateFor(findings: Finding[]): IdentityState {
  const high = findings.filter((finding) => finding.severity === "high" || finding.severity === "critical");
  const medium = findings.filter((finding) => finding.severity === "medium");
  if (high.length >= 2 || findings.some((finding) => finding.title === "Model mismatch without fallback disclosure")) {
    return "Likely Substitution";
  }
  if (high.length === 1 || medium.length >= 2) {
    return "Suspicious";
  }
  if (medium.length === 1 || findings.length > 0) {
    return "Needs Sample";
  }
  return "Consistent";
}

function riskStateFor(findings: Finding[]): RiskState {
  if (findings.some((finding) => finding.severity === "high" || finding.severity === "critical")) return "Probe";
  if (findings.length > 0) return "Sample";
  return "Watch";
}

function confidenceFor(sampleSize: number | undefined, findings: Finding[]): "low" | "medium" | "high" {
  const materialFindings = findings.filter((finding) => finding.severity === "high" || finding.severity === "critical").length;
  if ((sampleSize ?? 0) >= 50 && materialFindings >= 2) return "high";
  if ((sampleSize ?? 0) >= 10 && findings.length > 0) return "medium";
  return "low";
}

function nextActions(state: IdentityState): string[] {
  if (state === "Likely Substitution" || state === "Suspicious") {
    return [
      "Do not make a public supplier claim from this window alone.",
      "Collect a repeated, user-approved direct-provider baseline and aggregator-route sample.",
      "Ask the supplier to disclose fallback and routing policy for the claimed route."
    ];
  }
  if (state === "Needs Sample") {
    return [
      "Increase sample size before supplier-facing conclusions.",
      "Compare response shape, latency, token usage, and tool schema hash against a direct baseline."
    ];
  }
  return ["Continue passive route identity monitoring."];
}
