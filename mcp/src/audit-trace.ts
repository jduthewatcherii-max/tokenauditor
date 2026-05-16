import type { Finding, RiskState } from "./types.js";

export interface RedactedTrace {
  provider_host?: string;
  claimed_model?: string;
  observed_model?: string | null;
  latency_ms?: number;
  input_tokens?: number;
  output_tokens?: number;
  finish_reason?: string;
  fallback_disclosed?: boolean;
  retry_count?: number;
  tool_schema_hash?: string;
  content_redacted?: boolean;
}

export interface TraceAuditResult {
  risk_state: RiskState;
  confidence: "low" | "medium" | "high";
  findings: Finding[];
  recommended_next_actions: string[];
}

const PREMIUM_MODEL_PATTERN = /\b(?:gpt-[45]|opus|premium|reasoning|max)\b/i;

export function auditRedactedTrace(trace: RedactedTrace): TraceAuditResult {
  const findings: Finding[] = [];

  if (trace.content_redacted !== true) {
    findings.push({
      evidence_class: "redaction_signal",
      severity: "high",
      title: "Trace content is not marked redacted",
      detail: "User-supplied trace should be redacted before analysis or logging."
    });
  }

  if (trace.claimed_model && trace.observed_model && trace.claimed_model !== trace.observed_model) {
    findings.push({
      evidence_class: "baseline_drift_signal",
      severity: "high",
      title: "Claimed model differs from observed model",
      detail: `Claimed ${trace.claimed_model}, observed ${trace.observed_model}.`
    });
  }

  if (trace.claimed_model && PREMIUM_MODEL_PATTERN.test(trace.claimed_model) && trace.fallback_disclosed === false) {
    findings.push({
      evidence_class: "trace_signal",
      severity: "high",
      title: "Premium claimed route with undisclosed fallback",
      detail: "Claimed premium route has fallback disclosure set to false."
    });
  }

  if ((trace.retry_count ?? 0) > 0 && trace.fallback_disclosed === false) {
    findings.push({
      evidence_class: "trace_signal",
      severity: "medium",
      title: "Retry pattern without fallback disclosure",
      detail: "Retries appear in the trace while fallback disclosure is absent."
    });
  }

  if ((trace.latency_ms ?? 0) > 10000) {
    findings.push({
      evidence_class: "latency_signal",
      severity: "medium",
      title: "High latency route",
      detail: "Latency is above 10 seconds and should be compared against the claimed route baseline."
    });
  }

  if (trace.finish_reason === "tool_calls" && !trace.tool_schema_hash) {
    findings.push({
      evidence_class: "tool_call_signal",
      severity: "medium",
      title: "Tool call without schema hash",
      detail: "Trace ended in tool calls, but no tool schema hash was supplied."
    });
  }

  const risk_state = stateFromFindings(findings);
  return {
    risk_state,
    confidence: findings.length >= 2 ? "medium" : "low",
    findings,
    recommended_next_actions: nextActions(risk_state)
  };
}

function stateFromFindings(findings: Finding[]): RiskState {
  if (findings.some((finding) => finding.severity === "critical" || finding.severity === "high")) {
    return "Probe";
  }
  if (findings.length > 0) {
    return "Sample";
  }
  return "Watch";
}

function nextActions(state: RiskState): string[] {
  if (state === "Probe") {
    return [
      "Generate a user-approved probe plan before making supplier claims.",
      "Require approval for high-risk tool calls on this route.",
      "Keep raw evidence local until the user approves disclosure."
    ];
  }
  if (state === "Sample") {
    return [
      "Collect a bounded redacted sample window.",
      "Compare latency, token usage, fallback, and tool-call shape against baseline."
    ];
  }
  return [
    "Continue passive metadata observation.",
    "Avoid active probes until drift appears."
  ];
}
