import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";

import { defaultEventsPath } from "./events.js";
import { redactSecrets } from "./redaction.js";
import type { PolicyDecision, RiskState, TransparencyEvent } from "./types.js";

export interface GenerateReportInput {
  project_root?: string;
  events_path?: string;
  output_path?: string;
  include_raw_events?: boolean;
}

export interface GenerateReportResult {
  written: boolean;
  path: string;
  risk_state: RiskState;
  confidence: "low" | "medium" | "high";
  summary: string;
  invalid_event_lines: number;
}

interface StoredEvent extends TransparencyEvent {
  event_id?: string;
  created_at?: string;
}

export async function generateLocalReport(input: GenerateReportInput): Promise<GenerateReportResult> {
  const projectRoot = path.resolve(input.project_root ?? process.cwd());
  const eventsPath = path.resolve(input.events_path ?? defaultEventsPath(projectRoot));
  const outputPath = input.output_path
    ? path.resolve(input.output_path)
    : path.resolve(projectRoot, ".tokenauditor", "reports", "route-risk.md");
  const { events, invalid_event_lines } = await readEvents(eventsPath);
  const riskState = summarizeRisk(events);
  const confidence = events.length >= 5 ? "medium" : events.length > 0 ? "low" : "low";
  const summary = summaryFor(riskState, events);
  const markdown = renderReport({
    projectRoot,
    eventsPath,
    events,
    riskState,
    confidence,
    summary,
    invalidEventLines: invalid_event_lines,
    includeRawEvents: input.include_raw_events === true
  });

  await mkdir(path.dirname(outputPath), { recursive: true });
  await writeFile(outputPath, redactSecrets(markdown).text, "utf8");

  return {
    written: true,
    path: outputPath,
    risk_state: riskState,
    confidence,
    summary,
    invalid_event_lines
  };
}

async function readEvents(eventsPath: string): Promise<{ events: StoredEvent[]; invalid_event_lines: number }> {
  try {
    const content = await readFile(eventsPath, "utf8");
    const events: StoredEvent[] = [];
    let invalidEventLines = 0;
    for (const line of content.split("\n").filter(Boolean)) {
      try {
        events.push(JSON.parse(redactSecrets(line).text) as StoredEvent);
      } catch {
        invalidEventLines += 1;
      }
    }
    return { events, invalid_event_lines: invalidEventLines };
  } catch (error) {
    if (error instanceof Error && "code" in error && error.code === "ENOENT") {
      return { events: [], invalid_event_lines: 0 };
    }
    throw error;
  }
}

function summarizeRisk(events: StoredEvent[]): RiskState {
  if (events.some((event) => event.risk_state === "Probe" || event.policy_decision === "block" || event.policy_decision === "require_approval")) {
    return "Probe";
  }
  if (events.length > 0 || events.some((event) => event.risk_state === "Sample")) {
    return "Sample";
  }
  return "Watch";
}

function summaryFor(riskState: RiskState, events: StoredEvent[]): string {
  if (riskState === "Probe") {
    return `High-risk route or tool-call signals found across ${events.length} event(s). Human approval or a probe plan is recommended.`;
  }
  if (riskState === "Sample") {
    return `Non-blocking audit signals found across ${events.length} event(s). Collect a bounded redacted sample window.`;
  }
  return "No local transparency events found. Continue passive metadata observation.";
}

function renderReport(input: {
  projectRoot: string;
  eventsPath: string;
  events: StoredEvent[];
  riskState: RiskState;
  confidence: "low" | "medium" | "high";
  summary: string;
  invalidEventLines: number;
  includeRawEvents: boolean;
}): string {
  const decisions = countBy(input.events.map((event) => event.policy_decision).filter(Boolean) as PolicyDecision[]);
  const eventTypes = countBy(input.events.map((event) => event.event_type).filter(Boolean));

  const lines = [
    "# TokenAuditor Route Risk Memo",
    "",
    "## Executive Conclusion",
    "",
    `- Risk state: ${input.riskState}`,
    `- Confidence: ${input.confidence}`,
    `- Summary: ${input.summary}`,
    "",
    "## Roadside Inspection Policy",
    "",
    ...samplingPolicyLines(input.events),
    "",
    "## Secret Broker Lifecycle",
    "",
    ...secretBrokerLifecycleLines(input.events),
    "",
    "## Route / Gateway Signals",
    "",
    ...routeSignalLines(input.events),
    "",
    "## Suspected Model Substitution Evidence",
    "",
    ...modelSubstitutionLines(input.events),
    "",
    "## Degradation Window Evidence",
    "",
    ...degradationWindowLines(input.events),
    "",
    "## Blocked Or Escalated Attack Variants",
    "",
    ...blockedVariantLines(input.events),
    "",
    "## Why This Is Not A Supplier Accusation",
    "",
    "- These signals show local risk patterns and policy decisions, not definitive supplier intent.",
    "- A malicious intermediary can use conditional delivery, warm-up triggers, or route-specific behavior that finite local simulations cannot prove away.",
    "- Treat this memo as evidence for Watch / Sample / Probe decisions, not as a public fraud claim.",
    "",
    "## Probe Consent Required",
    "",
    "- TokenAuditor does not run active probes from this report.",
    "- A probe should only run after the user approves the target route, allowed data class, cost ceiling, and stop conditions.",
    "",
    "## Scope And Limitations",
    "",
    "- This report uses local redacted transparency events.",
    "- It does not prove that a router is safe or malicious.",
    "- One-off testing cannot defeat conditional delivery by itself.",
    "- Active probes require explicit user consent.",
    "",
    "## Evidence Summary",
    "",
    `- Project root: ${input.projectRoot}`,
    `- Events path: ${input.eventsPath}`,
    `- Event count: ${input.events.length}`,
    `- Invalid event lines skipped: ${input.invalidEventLines}`,
    `- Event types: ${formatCounts(eventTypes)}`,
    `- Policy decisions: ${formatCounts(decisions)}`,
    "",
    "## Recommended Next Actions",
    "",
    ...recommendedNextActions(input.riskState).map((action) => `- ${action}`),
    "",
    "## Redaction Statement",
    "",
    "- Raw secrets, API keys, session tokens, private keys, and raw prompt/response content are not required for this report."
  ];

  if (input.includeRawEvents) {
    lines.push("", "## Redacted Events", "", "```json");
    for (const event of input.events) {
      lines.push(JSON.stringify(event));
    }
    lines.push("```");
  }

  return `${lines.join("\n")}\n`;
}

function secretBrokerLifecycleLines(events: StoredEvent[]): string[] {
  const lines = new Set<string>();
  for (const event of events) {
    if (event.event_type !== "secret_broker_lifecycle") {
      continue;
    }
    const metadata = event.metadata ?? {};
    const action = stringMetadata(metadata.action, "unknown");
    const secretId = stringMetadata(metadata.secret_id, "unknown");
    const envVar = stringMetadata(metadata.env_var, "unknown");
    const commandHash = stringMetadata(metadata.command_hash, "unknown");
    const decision = event.policy_decision ?? "unknown";
    const secretValueRead = booleanMetadata(metadata.secret_value_read);
    const executed = booleanMetadata(metadata.executed);
    const exitCode = stringMetadata(metadata.exit_code, "none");
    lines.add(
      `- ${event.created_at ?? "unknown time"}: ${action} secret=${secretId} env=${envVar} decision=${decision} secret_value_read=${secretValueRead} executed=${executed} exit_code=${exitCode} command=${commandHash}`
    );
  }
  return lines.size > 0 ? [...lines] : ["- No secret broker lifecycle events were recorded."];
}

function samplingPolicyLines(events: StoredEvent[]): string[] {
  const lines = new Set<string>();
  for (const event of events) {
    if (
      event.event_type !== "sampling_policy_evaluation" &&
      event.event_type !== "roadside_tool_call_screen" &&
      event.event_type !== "roadside_secret_broker_screen"
    ) {
      continue;
    }
    for (const finding of event.findings ?? []) {
      if (finding.title === "Roadside sampling decision" || event.event_type === "sampling_policy_evaluation") {
        lines.add(`- ${finding.title}: ${finding.detail}`);
      }
    }
  }
  return lines.size > 0
    ? [...lines]
    : [
        "- Deep audit policy was not recorded in local events.",
        "- Recommended default: lightweight observation for most traffic; at most 5% deep audit for non-suspicious events; suspicious events bypass sampling."
      ];
}

function routeSignalLines(events: StoredEvent[]): string[] {
  const lines = new Set<string>();
  for (const event of events) {
    if (event.provider_host || event.claimed_model) {
      lines.add(`- Route context: host=${event.provider_host ?? "unknown"}, claimed_model=${event.claimed_model ?? "unknown"}`);
    }
    for (const finding of event.findings ?? []) {
      if (finding.evidence_class === "config_signal" || event.event_type === "route_discovery") {
        lines.add(`- ${finding.title}: ${finding.detail}`);
      }
    }
  }
  return lines.size > 0 ? [...lines] : ["- No route or gateway signals were recorded in local events."];
}

function modelSubstitutionLines(events: StoredEvent[]): string[] {
  const lines = new Set<string>();
  for (const event of events) {
    if (event.event_type !== "model_identity_comparison") {
      continue;
    }
    lines.add(`- Route context: host=${event.provider_host ?? "unknown"}, claimed_model=${event.claimed_model ?? "unknown"}`);
    for (const finding of event.findings ?? []) {
      lines.add(`- ${finding.title}: ${finding.detail}`);
    }
  }
  return lines.size > 0
    ? [...lines]
    : ["- No model substitution evidence was recorded. Use compare_model_identity with redacted baseline and observed route summaries."];
}

function degradationWindowLines(events: StoredEvent[]): string[] {
  const lines = new Set<string>();
  for (const event of events) {
    if (event.event_type !== "degradation_window_evaluation") {
      continue;
    }
    lines.add(`- Route context: host=${event.provider_host ?? "unknown"}, claimed_model=${event.claimed_model ?? "unknown"}`);
    for (const finding of event.findings ?? []) {
      lines.add(`- ${finding.title}: ${finding.detail}`);
    }
  }
  return lines.size > 0
    ? [...lines]
    : ["- No degradation window evidence was recorded. Use evaluate_degradation_window with comparable baseline and current windows."];
}

function blockedVariantLines(events: StoredEvent[]): string[] {
  const lines = new Set<string>();
  for (const event of events) {
    if (event.policy_decision !== "block" && event.policy_decision !== "require_approval") {
      continue;
    }
    const titles = [...new Set((event.findings ?? []).map((finding) => finding.title))];
    const decision = event.policy_decision === "block" ? "blocked" : "requires approval";
    lines.add(`- ${event.event_type}: ${decision}${titles.length > 0 ? ` (${titles.join("; ")})` : ""}`);
  }
  return lines.size > 0 ? [...lines] : ["- No blocked or approval-gated attack variants were recorded in local events."];
}

function stringMetadata(value: unknown, fallback: string): string {
  if (typeof value === "string") {
    return value;
  }
  if (typeof value === "number" || typeof value === "boolean") {
    return String(value);
  }
  if (value === null) {
    return "null";
  }
  return fallback;
}

function booleanMetadata(value: unknown): string {
  return typeof value === "boolean" ? String(value) : "unknown";
}

function recommendedNextActions(riskState: RiskState): string[] {
  if (riskState === "Probe") {
    return [
      "Require human approval for high-risk tool calls on this route.",
      "Generate a user-approved probe plan before making supplier claims.",
      "Keep raw evidence local unless the user explicitly approves disclosure."
    ];
  }
  if (riskState === "Sample") {
    return [
      "Collect a bounded redacted sample window.",
      "Compare latency, fallback, token usage, and tool-call shape against baseline."
    ];
  }
  return [
    "Continue passive metadata observation.",
    "Avoid active probes until drift appears."
  ];
}

function countBy(values: string[]): Record<string, number> {
  return values.reduce<Record<string, number>>((acc, value) => {
    acc[value] = (acc[value] ?? 0) + 1;
    return acc;
  }, {});
}

function formatCounts(counts: Record<string, number>): string {
  const entries = Object.entries(counts);
  if (entries.length === 0) {
    return "none";
  }
  return entries.map(([key, value]) => `${key}=${value}`).join(", ");
}
