import type { Finding, RiskState } from "./types.js";

export type DegradationState = "Stable" | "Needs Sample" | "Possible Degradation" | "Material Degradation";

export interface DegradationWindow {
  sample_size: number;
  coding_pass_rate?: number;
  reasoning_score?: number;
  tool_success_rate?: number;
  instruction_following_score?: number;
  long_context_recall_score?: number;
  avg_latency_ms?: number;
  avg_output_tokens?: number;
  retry_rate?: number;
  cost_per_success?: number;
}

export interface EvaluateDegradationWindowInput {
  provider_host?: string;
  claimed_model?: string;
  baseline_window: DegradationWindow;
  current_window: DegradationWindow;
}

export interface EvaluateDegradationWindowResult {
  risk_state: RiskState;
  degradation_state: DegradationState;
  confidence: "low" | "medium" | "high";
  affected_areas: string[];
  degradation_score: number;
  findings: Finding[];
  recommended_next_actions: string[];
}

interface QualityMetric {
  key: keyof DegradationWindow;
  area: string;
  title: string;
}

const QUALITY_METRICS: QualityMetric[] = [
  { key: "coding_pass_rate", area: "coding", title: "Coding pass rate degraded" },
  { key: "reasoning_score", area: "reasoning", title: "Reasoning score degraded" },
  { key: "tool_success_rate", area: "tool_use", title: "Tool success rate degraded" },
  { key: "instruction_following_score", area: "instruction_following", title: "Instruction following degraded" },
  { key: "long_context_recall_score", area: "long_context", title: "Long-context recall degraded" }
];

export function evaluateDegradationWindow(input: EvaluateDegradationWindowInput): EvaluateDegradationWindowResult {
  const findings: Finding[] = [];
  const affectedAreas = new Set<string>();
  const baseline = input.baseline_window;
  const current = input.current_window;
  const sampleSize = Math.min(baseline.sample_size, current.sample_size);

  for (const metric of QUALITY_METRICS) {
    const baselineValue = numberValue(baseline[metric.key]);
    const currentValue = numberValue(current[metric.key]);
    if (baselineValue === undefined || currentValue === undefined) {
      continue;
    }
    const drop = baselineValue - currentValue;
    if (drop >= 0.25) {
      affectedAreas.add(metric.area);
      findings.push({
        evidence_class: "baseline_drift_signal",
        severity: "high",
        title: metric.title,
        detail: `${metric.area} dropped from ${formatPercent(baselineValue)} to ${formatPercent(currentValue)}.`
      });
    } else if (drop >= 0.12) {
      affectedAreas.add(metric.area);
      findings.push({
        evidence_class: "baseline_drift_signal",
        severity: "medium",
        title: metric.title,
        detail: `${metric.area} dropped from ${formatPercent(baselineValue)} to ${formatPercent(currentValue)}.`
      });
    }
  }

  if (ratioIncrease(current.avg_latency_ms, baseline.avg_latency_ms) >= 2) {
    affectedAreas.add("latency");
    findings.push({
      evidence_class: "latency_signal",
      severity: "high",
      title: "Latency materially increased",
      detail: `Average latency rose from ${baseline.avg_latency_ms}ms to ${current.avg_latency_ms}ms.`
    });
  } else if (ratioIncrease(current.avg_latency_ms, baseline.avg_latency_ms) >= 1.5) {
    affectedAreas.add("latency");
    findings.push({
      evidence_class: "latency_signal",
      severity: "medium",
      title: "Latency increased",
      detail: `Average latency rose from ${baseline.avg_latency_ms}ms to ${current.avg_latency_ms}ms.`
    });
  }

  if (ratioIncrease(current.avg_output_tokens, baseline.avg_output_tokens) >= 1.4) {
    affectedAreas.add("token_efficiency");
    findings.push({
      evidence_class: "usage_signal",
      severity: "medium",
      title: "Token efficiency degraded",
      detail: `Average output tokens rose from ${baseline.avg_output_tokens} to ${current.avg_output_tokens}.`
    });
  }

  const retryIncrease = delta(current.retry_rate, baseline.retry_rate);
  if (retryIncrease >= 0.25) {
    affectedAreas.add("retry_stability");
    findings.push({
      evidence_class: "usage_signal",
      severity: "high",
      title: "Retry rate materially increased",
      detail: `Retry rate rose from ${formatPercent(baseline.retry_rate)} to ${formatPercent(current.retry_rate)}.`
    });
  } else if (retryIncrease >= 0.12) {
    affectedAreas.add("retry_stability");
    findings.push({
      evidence_class: "usage_signal",
      severity: "medium",
      title: "Retry rate increased",
      detail: `Retry rate rose from ${formatPercent(baseline.retry_rate)} to ${formatPercent(current.retry_rate)}.`
    });
  }

  if (ratioIncrease(current.cost_per_success, baseline.cost_per_success) >= 1.4) {
    affectedAreas.add("cost_efficiency");
    findings.push({
      evidence_class: "billing_signal",
      severity: "medium",
      title: "Cost per success increased",
      detail: `Cost per successful task rose from ${baseline.cost_per_success} to ${current.cost_per_success}.`
    });
  }

  if (sampleSize < 10) {
    findings.push({
      evidence_class: "policy_signal",
      severity: "low",
      title: "Small degradation window",
      detail: `Smallest comparison window has ${sampleSize} sample(s); trend claims need a larger repeated window.`
    });
  }

  const degradationScore = degradationScoreFor(findings);
  const degradationState = degradationStateFor(findings, affectedAreas.size);
  const riskState = riskStateFor(findings);

  return {
    risk_state: riskState,
    degradation_state: degradationState,
    confidence: confidenceFor(sampleSize, findings),
    affected_areas: [...affectedAreas],
    degradation_score: degradationScore,
    findings,
    recommended_next_actions: nextActions(degradationState)
  };
}

function numberValue(value: unknown): number | undefined {
  return typeof value === "number" && Number.isFinite(value) ? value : undefined;
}

function ratioIncrease(current?: number, baseline?: number): number {
  if (current === undefined || baseline === undefined || baseline <= 0) return 0;
  return current / baseline;
}

function delta(current?: number, baseline?: number): number {
  if (current === undefined || baseline === undefined) return 0;
  return current - baseline;
}

function formatPercent(value?: number): string {
  if (value === undefined) return "unknown";
  return `${Math.round(value * 100)}%`;
}

function degradationScoreFor(findings: Finding[]): number {
  const score = findings.reduce((sum, finding) => {
    if (finding.severity === "critical") return sum + 0.4;
    if (finding.severity === "high") return sum + 0.25;
    if (finding.severity === "medium") return sum + 0.12;
    return sum + 0.04;
  }, 0);
  return Math.min(1, Number(score.toFixed(2)));
}

function degradationStateFor(findings: Finding[], affectedAreas: number): DegradationState {
  const high = findings.filter((finding) => finding.severity === "high" || finding.severity === "critical");
  const medium = findings.filter((finding) => finding.severity === "medium");
  if (high.length >= 2 || (high.length >= 1 && affectedAreas >= 3)) return "Material Degradation";
  if (high.length === 1 || medium.length >= 2) return "Possible Degradation";
  if (medium.length === 1 || findings.length > 0) return "Needs Sample";
  return "Stable";
}

function riskStateFor(findings: Finding[]): RiskState {
  if (findings.some((finding) => finding.severity === "high" || finding.severity === "critical")) return "Probe";
  if (findings.length > 0) return "Sample";
  return "Watch";
}

function confidenceFor(sampleSize: number, findings: Finding[]): "low" | "medium" | "high" {
  const high = findings.filter((finding) => finding.severity === "high" || finding.severity === "critical").length;
  if (sampleSize >= 50 && high >= 2) return "high";
  if (sampleSize >= 20 && findings.length > 0) return "medium";
  return "low";
}

function nextActions(state: DegradationState): string[] {
  if (state === "Material Degradation" || state === "Possible Degradation") {
    return [
      "Treat this as a quality drift signal, not proof of malicious downgrading.",
      "Repeat the benchmark window with user-approved prompts and a direct-provider baseline.",
      "Separate coding, reasoning, long-context, tool-use, and cost-efficiency findings in the report."
    ];
  }
  if (state === "Needs Sample") {
    return [
      "Increase sample size before making trend claims.",
      "Keep task mix, prompt parameters, and time window comparable."
    ];
  }
  return ["Continue passive quality-window monitoring."];
}
