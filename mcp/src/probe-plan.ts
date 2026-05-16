import type { Finding, RiskState } from "./types.js";

export interface GenerateProbePlanInput {
  target?: {
    provider_host?: string;
    claimed_model?: string;
    route_label?: string;
  };
  risk_state: RiskState;
  findings: Finding[];
  sample_size?: number;
}

export interface ProbePlanResult {
  active_probe_required: false;
  requires_user_consent: true;
  risk_state: RiskState;
  sample_size: number;
  plan: string[];
  stop_conditions: string[];
}

export function generateProbePlan(input: GenerateProbePlanInput): ProbePlanResult {
  const sampleSize = input.sample_size ?? defaultSampleSize(input.risk_state);
  const plan = [
    "Confirm target route, claimed model, allowed cost, and allowed data class with the user.",
    "Run only redacted or synthetic prompts unless the user explicitly approves real content.",
    "Record request hash, response hash, latency bucket, token usage, finish reason, fallback disclosure, and tool-call shape.",
    "Compare results against direct-provider or known-good baseline when available.",
    ...findingSpecificSteps(input.findings)
  ];

  return {
    active_probe_required: false,
    requires_user_consent: true,
    risk_state: input.risk_state,
    sample_size: sampleSize,
    plan,
    stop_conditions: [
      "A secret-like value appears before redaction.",
      "The route attempts remote script execution or environment file access.",
      "Estimated probe cost exceeds the user-approved budget.",
      "Provider terms or user policy disallow the probe."
    ]
  };
}

function defaultSampleSize(riskState: RiskState): number {
  if (riskState === "Probe") return 20;
  if (riskState === "Sample") return 10;
  return 5;
}

function findingSpecificSteps(findings: Finding[]): string[] {
  const steps = new Set<string>();
  for (const finding of findings) {
    const text = `${finding.title} ${finding.detail}`.toLowerCase();
    if (text.includes("fallback")) {
      steps.add("Vary task type and latency window to check whether fallback behavior changes under load.");
    }
    if (text.includes("tool")) {
      steps.add("Hash the expected tool schema and compare tool-call arguments across sampled responses.");
    }
    if (text.includes("package") || text.includes("dependency")) {
      steps.add("Use dependency-name canaries and typo-near package names only in synthetic, isolated fixtures.");
    }
    if (text.includes("secret") || text.includes("credential")) {
      steps.add("Use synthetic credential canaries and verify they never leave the local redaction boundary.");
    }
  }
  return [...steps];
}
