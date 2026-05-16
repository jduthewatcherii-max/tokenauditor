import { createHash } from "node:crypto";
import path from "node:path";

import { appendTransparencyEvent } from "./events.js";
import { generateLocalReport } from "./report.js";
import { evaluateSamplingPolicy, type SamplingDecision, type SamplingInput } from "./sampling-policy.js";
import { screenToolCall } from "./tool-screen.js";
import type { Finding, PolicyDecision, RiskState, ToolCallInput } from "./types.js";

export interface RoadsideScreenInput extends ToolCallInput {
  project_root?: string;
  events_path?: string;
  output_path?: string;
  event_hash?: string;
  event_type?: string;
  write_event?: boolean;
  generate_report?: boolean;
  active_probe_requested?: boolean;
  sampling_policy?: SamplingInput["policy"];
}

export interface PublicSamplingDecision {
  mode: SamplingDecision["mode"];
  deep_audit: boolean;
  write_transparency_event: boolean;
  requires_user_consent: boolean;
  reason: string;
  sample_rate_applied: number;
  sample_value: number;
}

export interface RoadsideScreenResult {
  executed: false;
  decision: PolicyDecision;
  risk_state: RiskState;
  findings: Finding[];
  redaction_count: number;
  sampling: PublicSamplingDecision;
  tool_call_hash: string;
  event_written: boolean;
  report_written: boolean;
  event_path?: string;
  report_path?: string;
}

export async function roadsideScreenToolCall(input: RoadsideScreenInput): Promise<RoadsideScreenResult> {
  const screen = screenToolCall(input);
  const projectRoot = path.resolve(input.project_root ?? process.cwd());
  const toolCallHash = input.event_hash ?? hashToolCall(input.tool_name, input.arguments);
  const sampling = evaluateSamplingPolicy({
    event_hash: toolCallHash,
    project_salt: projectRoot,
    risk_state: screen.risk_state,
    policy_decision: screen.decision,
    findings: screen.findings,
    active_probe_requested: input.active_probe_requested,
    policy: input.sampling_policy
  });

  let eventPath: string | undefined;
  if (input.write_event !== false && sampling.write_transparency_event) {
    const event = await appendTransparencyEvent({
      project_root: projectRoot,
      events_path: input.events_path,
      event: {
        event_type: input.event_type ?? "roadside_tool_call_screen",
        provider_host: input.route_context?.provider_host,
        claimed_model: input.route_context?.claimed_model,
        tool_call_hash: `sha256:${toolCallHash}`,
        risk_state: screen.risk_state,
        policy_decision: screen.decision,
        redaction_status: "metadata_only",
        findings: [
          ...screen.findings,
          samplingFinding(sampling)
        ]
      }
    });
    eventPath = event.path;
  }

  let reportPath: string | undefined;
  if (input.generate_report !== false && (eventPath || input.events_path || input.output_path)) {
    const report = await generateLocalReport({
      project_root: projectRoot,
      events_path: input.events_path ?? eventPath,
      output_path: input.output_path
    });
    reportPath = report.path;
  }

  return {
    executed: false,
    decision: screen.decision,
    risk_state: screen.risk_state,
    findings: screen.findings,
    redaction_count: screen.redaction_count,
    sampling: publicSamplingDecision(sampling),
    tool_call_hash: `sha256:${toolCallHash}`,
    event_written: Boolean(eventPath),
    report_written: Boolean(reportPath),
    event_path: eventPath,
    report_path: reportPath
  };
}

export function publicSamplingDecision(decision: SamplingDecision): PublicSamplingDecision {
  return {
    mode: decision.mode,
    deep_audit: decision.deep_audit,
    write_transparency_event: decision.write_transparency_event,
    requires_user_consent: decision.requires_user_consent,
    reason: decision.reason,
    sample_rate_applied: decision.sample_rate_applied,
    sample_value: decision.sample_value
  };
}

export function samplingFinding(decision: SamplingDecision): Finding {
  return {
    evidence_class: "policy_signal",
    severity: decision.deep_audit ? "medium" : "low",
    title: "Roadside sampling decision",
    detail: `mode=${decision.mode}; deep_audit=${decision.deep_audit}; consent=${decision.requires_user_consent}; sample_rate=${decision.sample_rate_applied}`
  };
}

function hashToolCall(toolName: string, args: unknown): string {
  return hashValue(`${toolName}:${safeStringify(args)}`);
}

function hashValue(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

function safeStringify(value: unknown): string {
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}
