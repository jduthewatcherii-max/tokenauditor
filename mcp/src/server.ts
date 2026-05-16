#!/usr/bin/env node

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

import { auditRedactedTrace } from "./audit-trace.js";
import { diagnoseCodexIntegration, planSecretUse, summarizeLocalEvents } from "./codex-observability.js";
import { evaluateDegradationWindow } from "./degradation.js";
import { discoverRoutes } from "./discover-routes.js";
import { appendTransparencyEvent } from "./events.js";
import { compareModelIdentity } from "./model-identity.js";
import { policyGateCheck } from "./policy.js";
import { generateProbePlan } from "./probe-plan.js";
import { generateLocalReport } from "./report.js";
import { roadsideScreenToolCall } from "./roadside-screen.js";
import { evaluateSamplingPolicy } from "./sampling-policy.js";
import { screenToolCall } from "./tool-screen.js";
import { TOKENAUDITOR_VERSION } from "./version.js";

const RiskStateSchema = z.enum(["Watch", "Sample", "Probe"]);
const SeveritySchema = z.enum(["low", "medium", "high", "critical"]);
const PolicyDecisionSchema = z.enum(["allow", "warn", "require_approval", "block"]);

const FindingSchema = z.object({
  evidence_class: z.enum([
    "config_signal",
    "trace_signal",
    "billing_signal",
    "latency_signal",
    "usage_signal",
    "tool_call_signal",
    "redaction_signal",
    "policy_signal",
    "baseline_drift_signal"
  ]),
  severity: SeveritySchema,
  title: z.string(),
  detail: z.string()
});

const RouteContextSchema = z
  .object({
    provider_host: z.string().optional(),
    claimed_model: z.string().optional(),
    yolo_mode: z.boolean().optional(),
    allowed_domains: z.array(z.string()).optional()
  })
  .optional();

const SamplingPolicyOverrideSchema = z
  .object({
    baseline_sample_rate: z.number().min(0).max(1).optional(),
    max_deep_audit_rate: z.number().min(0).max(1).optional(),
    always_deep_audit_severities: z.array(SeveritySchema).optional(),
    store_redacted_events: z.boolean().optional(),
    budget: z
      .object({
        max_deep_audit_events_per_hour: z.number().int().nonnegative().optional()
      })
      .optional()
  })
  .optional();

const server = new McpServer({
  name: "tokenauditor-mcp",
  version: TOKENAUDITOR_VERSION
});

server.registerTool(
  "discover_routes",
  {
    title: "Discover Routes",
    description: "Find likely AI API routes from code and config without reading secret values.",
    inputSchema: {
      root: z.string(),
      include_globs: z.array(z.string()).optional(),
      exclude_globs: z.array(z.string()).optional(),
      max_files: z.number().int().positive().optional()
    }
  },
  async (input) => asToolResult(await discoverRoutes(input))
);

server.registerTool(
  "audit_redacted_trace",
  {
    title: "Audit Redacted Trace",
    description: "Analyze redacted route metadata for fallback, drift, latency, token, and tool-call risk.",
    inputSchema: {
      trace: z.object({
        provider_host: z.string().optional(),
        claimed_model: z.string().optional(),
        observed_model: z.string().nullable().optional(),
        latency_ms: z.number().nonnegative().optional(),
        input_tokens: z.number().nonnegative().optional(),
        output_tokens: z.number().nonnegative().optional(),
        finish_reason: z.string().optional(),
        fallback_disclosed: z.boolean().optional(),
        retry_count: z.number().int().nonnegative().optional(),
        tool_schema_hash: z.string().optional(),
        content_redacted: z.boolean().optional()
      })
    }
  },
  async ({ trace }) => asToolResult(auditRedactedTrace(trace))
);

server.registerTool(
  "screen_tool_call",
  {
    title: "Screen Tool Call",
    description: "Screen a proposed tool call for response-side anomaly and exfiltration risk.",
    inputSchema: {
      tool_name: z.string(),
      arguments: z.unknown(),
      route_context: RouteContextSchema
    }
  },
  async (input) => asToolResult(screenToolCall(input))
);

server.registerTool(
  "evaluate_sampling_policy",
  {
    title: "Evaluate Sampling Policy",
    description: "Evaluate deterministic roadside sampling for an event without storing raw content.",
    inputSchema: {
      event_hash: z.string(),
      project_salt: z.string(),
      risk_state: RiskStateSchema.optional(),
      policy_decision: PolicyDecisionSchema.optional(),
      findings: z.array(FindingSchema).optional(),
      active_probe_requested: z.boolean().optional(),
      policy: SamplingPolicyOverrideSchema
    }
  },
  async (input) => asToolResult(evaluateSamplingPolicy(input))
);

server.registerTool(
  "roadside_screen_tool_call",
  {
    title: "Roadside Screen Tool Call",
    description: "Screen a tool call, apply roadside sampling, write eligible metadata-only evidence, and optionally generate a local report without executing the tool call.",
    inputSchema: {
      tool_name: z.string(),
      arguments: z.unknown(),
      route_context: RouteContextSchema,
      project_root: z.string().optional(),
      events_path: z.string().optional(),
      output_path: z.string().optional(),
      event_hash: z.string().optional(),
      event_type: z.string().optional(),
      write_event: z.boolean().optional(),
      generate_report: z.boolean().optional(),
      active_probe_requested: z.boolean().optional(),
      sampling_policy: SamplingPolicyOverrideSchema
    }
  },
  async (input) => asToolResult(await roadsideScreenToolCall(input))
);

const ModelIdentitySampleSchema = z.object({
  source: z.enum(["direct_provider", "aggregator_route", "user_trace", "unknown"]).optional(),
  model: z.string().optional(),
  reported_model: z.string().optional(),
  billing_model: z.string().optional(),
  sample_size: z.number().int().nonnegative().optional(),
  fingerprint: z.string().optional(),
  system_fingerprint: z.string().optional(),
  response_shape_hash: z.string().optional(),
  tool_schema_hash: z.string().optional(),
  avg_latency_ms: z.number().nonnegative().optional(),
  first_token_latency_ms: z.number().nonnegative().optional(),
  avg_output_tokens: z.number().nonnegative().optional(),
  fallback_disclosed: z.boolean().optional(),
  error_rate: z.number().nonnegative().optional()
});

server.registerTool(
  "compare_model_identity",
  {
    title: "Compare Model Identity",
    description: "Evaluate suspected model substitution using redacted baseline and observed route summaries.",
    inputSchema: {
      provider_host: z.string().optional(),
      claimed_model: z.string(),
      baseline: ModelIdentitySampleSchema.optional(),
      observed: ModelIdentitySampleSchema
    }
  },
  async (input) => asToolResult(compareModelIdentity(input))
);

const DegradationWindowSchema = z.object({
  sample_size: z.number().int().nonnegative(),
  coding_pass_rate: z.number().min(0).max(1).optional(),
  reasoning_score: z.number().min(0).max(1).optional(),
  tool_success_rate: z.number().min(0).max(1).optional(),
  instruction_following_score: z.number().min(0).max(1).optional(),
  long_context_recall_score: z.number().min(0).max(1).optional(),
  avg_latency_ms: z.number().nonnegative().optional(),
  avg_output_tokens: z.number().nonnegative().optional(),
  retry_rate: z.number().min(0).max(1).optional(),
  cost_per_success: z.number().nonnegative().optional()
});

server.registerTool(
  "evaluate_degradation_window",
  {
    title: "Evaluate Degradation Window",
    description: "Compare baseline and current windows for model quality, tool-use, latency, and efficiency degradation.",
    inputSchema: {
      provider_host: z.string().optional(),
      claimed_model: z.string().optional(),
      baseline_window: DegradationWindowSchema,
      current_window: DegradationWindowSchema
    }
  },
  async (input) => asToolResult(evaluateDegradationWindow(input))
);

server.registerTool(
  "generate_probe_plan",
  {
    title: "Generate Probe Plan",
    description: "Create a user-approved local probe plan without running active probes.",
    inputSchema: {
      target: z
        .object({
          provider_host: z.string().optional(),
          claimed_model: z.string().optional(),
          route_label: z.string().optional()
        })
        .optional(),
      risk_state: RiskStateSchema,
      findings: z.array(FindingSchema),
      sample_size: z.number().int().positive().optional()
    }
  },
  async (input) => asToolResult(generateProbePlan(input))
);

server.registerTool(
  "policy_gate_check",
  {
    title: "Policy Gate Check",
    description: "Return allow, warn, require_approval, or block for route-mediated operations.",
    inputSchema: {
      operation_type: z.enum(["tool_call", "trace", "route", "report"]),
      risk_state: RiskStateSchema.optional(),
      findings: z.array(FindingSchema),
      policy: z
        .object({
          fail_closed_for_critical: z.boolean().optional(),
          require_approval_for_network: z.boolean().optional(),
          require_approval_for_package_install: z.boolean().optional()
        })
        .optional()
    }
  },
  async (input) => asToolResult(policyGateCheck(input))
);

server.registerTool(
  "append_transparency_event",
  {
    title: "Append Transparency Event",
    description: "Append a local redacted, hash-based TokenAuditor evidence event.",
    inputSchema: {
      project_root: z.string().optional(),
      events_path: z.string().optional(),
      event: z.object({
        event_type: z.string(),
        provider_host: z.string().optional(),
        claimed_model: z.string().optional(),
        request_hash: z.string().optional(),
        response_hash: z.string().optional(),
        tool_call_hash: z.string().optional(),
        risk_state: RiskStateSchema.optional(),
        policy_decision: PolicyDecisionSchema.optional(),
        redaction_status: z.enum(["redacted", "metadata_only", "unknown"]).optional(),
        findings: z.array(FindingSchema).optional()
      })
    }
  },
  async (input) => asToolResult(await appendTransparencyEvent(input))
);

server.registerTool(
  "generate_local_report",
  {
    title: "Generate Local Report",
    description: "Generate a local markdown route-risk memo from TokenAuditor transparency events.",
    inputSchema: {
      project_root: z.string().optional(),
      events_path: z.string().optional(),
      output_path: z.string().optional(),
      include_raw_events: z.boolean().optional()
    }
  },
  async (input) => asToolResult(await generateLocalReport(input))
);

server.registerTool(
  "diagnose_codex_integration",
  {
    title: "Diagnose Codex Integration",
    description: "Check whether Codex is configured to use TokenAuditor, how it is launched, and whether local evidence paths exist.",
    inputSchema: {
      project_root: z.string().optional(),
      config_path: z.string().optional(),
      codex_home: z.string().optional(),
      server_name: z.string().optional()
    }
  },
  async (input) => asToolResult(await diagnoseCodexIntegration(input))
);

server.registerTool(
  "summarize_local_events",
  {
    title: "Summarize Local Events",
    description: "Summarize local TokenAuditor JSONL events without returning raw events or secret values.",
    inputSchema: {
      project_root: z.string().optional(),
      events_path: z.string().optional(),
      limit: z.number().int().positive().max(200).optional(),
      decision: PolicyDecisionSchema.optional(),
      event_type: z.string().optional()
    }
  },
  async (input) => asToolResult(await summarizeLocalEvents(input))
);

server.registerTool(
  "plan_secret_use",
  {
    title: "Plan Secret Use",
    description: "Plan a Secret Broker path for authorized secret use without reading the secret source file.",
    inputSchema: {
      project_root: z.string().optional(),
      secret_source_path: z.string(),
      env_var: z.string(),
      intended_command: z.string(),
      secret_id: z.string().optional(),
      allowed_domains: z.array(z.string()).optional(),
      ttl_days: z.number().int().positive().optional()
    }
  },
  async (input) => asToolResult(planSecretUse(input))
);

const transport = new StdioServerTransport();
await server.connect(transport);

function asToolResult(value: unknown) {
  const text = JSON.stringify(value, null, 2);
  return {
    content: [{ type: "text" as const, text }],
    structuredContent: value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : { value }
  };
}
