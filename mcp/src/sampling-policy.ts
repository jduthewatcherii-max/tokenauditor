import { createHash } from "node:crypto";

import type { Finding, PolicyDecision, RiskState, Severity } from "./types.js";

export type SamplingMode = "light_observe" | "baseline_sample" | "suspicion_deep_audit" | "probe_plan_required";

export interface SamplingPolicy {
  mode: "roadside";
  baseline_sample_rate: number;
  max_deep_audit_rate: number;
  always_deep_audit_severities: Severity[];
  probe_requires_user_consent: true;
  store_raw_content: false;
  store_redacted_events: boolean;
  budget: {
    max_deep_audit_events_per_hour: number;
    max_probe_samples_without_consent: 0;
  };
}

export interface SamplingInput {
  event_hash: string;
  project_salt: string;
  risk_state?: RiskState;
  policy_decision?: PolicyDecision;
  findings?: Finding[];
  active_probe_requested?: boolean;
  policy?: PartialSamplingPolicy;
}

export interface SamplingDecision {
  mode: SamplingMode;
  deep_audit: boolean;
  write_transparency_event: boolean;
  requires_user_consent: boolean;
  reason: string;
  sample_rate_applied: number;
  sample_value: number;
  policy: SamplingPolicy;
}

type PartialSamplingPolicy = Partial<Omit<SamplingPolicy, "budget">> & {
  budget?: Partial<SamplingPolicy["budget"]>;
};

export const DEFAULT_SAMPLING_POLICY: SamplingPolicy = {
  mode: "roadside",
  baseline_sample_rate: 0.01,
  max_deep_audit_rate: 0.05,
  always_deep_audit_severities: ["high", "critical"],
  probe_requires_user_consent: true,
  store_raw_content: false,
  store_redacted_events: true,
  budget: {
    max_deep_audit_events_per_hour: 100,
    max_probe_samples_without_consent: 0
  }
};

export function evaluateSamplingPolicy(input: SamplingInput): SamplingDecision {
  const policy = normalizePolicy(input.policy);
  const sampleRate = clampRate(Math.min(policy.baseline_sample_rate, policy.max_deep_audit_rate));
  const sampleValue = deterministicSampleValue(input.project_salt, input.event_hash);
  const findings = input.findings ?? [];

  if (input.active_probe_requested === true || input.risk_state === "Probe") {
    return {
      mode: "probe_plan_required",
      deep_audit: true,
      write_transparency_event: policy.store_redacted_events,
      requires_user_consent: policy.probe_requires_user_consent,
      reason: "Probe-level route risk bypasses baseline sampling and requires explicit user consent before active probing.",
      sample_rate_applied: 1,
      sample_value: sampleValue,
      policy
    };
  }

  if (isSuspicious(input, findings, policy)) {
    return {
      mode: "suspicion_deep_audit",
      deep_audit: true,
      write_transparency_event: policy.store_redacted_events,
      requires_user_consent: input.policy_decision === "require_approval",
      reason: "Suspicious signal bypasses baseline sampling and enters deep audit.",
      sample_rate_applied: 1,
      sample_value: sampleValue,
      policy
    };
  }

  if (sampleValue < sampleRate) {
    return {
      mode: "baseline_sample",
      deep_audit: true,
      write_transparency_event: policy.store_redacted_events,
      requires_user_consent: false,
      reason: "Low-risk event selected by deterministic roadside baseline sampling.",
      sample_rate_applied: sampleRate,
      sample_value: sampleValue,
      policy
    };
  }

  return {
    mode: "light_observe",
    deep_audit: false,
    write_transparency_event: false,
    requires_user_consent: false,
    reason: "Low-risk event stayed in lightweight roadside observation.",
    sample_rate_applied: sampleRate,
    sample_value: sampleValue,
    policy
  };
}

function normalizePolicy(overrides: PartialSamplingPolicy = {}): SamplingPolicy {
  return {
    ...DEFAULT_SAMPLING_POLICY,
    ...overrides,
    mode: "roadside",
    baseline_sample_rate: clampRate(overrides.baseline_sample_rate ?? DEFAULT_SAMPLING_POLICY.baseline_sample_rate),
    max_deep_audit_rate: clampRate(overrides.max_deep_audit_rate ?? DEFAULT_SAMPLING_POLICY.max_deep_audit_rate),
    probe_requires_user_consent: true,
    store_raw_content: false,
    store_redacted_events: overrides.store_redacted_events ?? DEFAULT_SAMPLING_POLICY.store_redacted_events,
    budget: {
      ...DEFAULT_SAMPLING_POLICY.budget,
      ...overrides.budget,
      max_probe_samples_without_consent: 0
    }
  };
}

function isSuspicious(input: SamplingInput, findings: Finding[], policy: SamplingPolicy): boolean {
  if (input.policy_decision === "block" || input.policy_decision === "require_approval") {
    return true;
  }
  if (input.risk_state === "Sample") {
    return true;
  }
  return findings.some((finding) => policy.always_deep_audit_severities.includes(finding.severity));
}

function deterministicSampleValue(projectSalt: string, eventHash: string): number {
  const digest = createHash("sha256").update(`${projectSalt}:${eventHash}`).digest("hex").slice(0, 13);
  return Number.parseInt(digest, 16) / 0x10000000000000;
}

function clampRate(value: number): number {
  if (!Number.isFinite(value) || value <= 0) {
    return 0;
  }
  if (value >= 1) {
    return 1;
  }
  return value;
}
