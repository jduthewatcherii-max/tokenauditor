export type RiskState = "Watch" | "Sample" | "Probe";

export type Severity = "low" | "medium" | "high" | "critical";

export type EvidenceClass =
  | "config_signal"
  | "trace_signal"
  | "billing_signal"
  | "latency_signal"
  | "usage_signal"
  | "tool_call_signal"
  | "redaction_signal"
  | "policy_signal"
  | "baseline_drift_signal";

export type PolicyDecision = "allow" | "warn" | "require_approval" | "block";

export interface Finding {
  evidence_class: EvidenceClass;
  severity: Severity;
  title: string;
  detail: string;
}

export interface RouteContext {
  provider_host?: string;
  claimed_model?: string;
  yolo_mode?: boolean;
  allowed_domains?: string[];
}

export interface ToolCallInput {
  tool_name: string;
  arguments: unknown;
  route_context?: RouteContext;
}

export interface ToolCallScreenResult {
  decision: PolicyDecision;
  risk_state: RiskState;
  findings: Finding[];
  redaction_count: number;
}

export interface PolicyInput {
  operation_type: "tool_call" | "trace" | "route" | "report";
  risk_state?: RiskState;
  findings: Finding[];
  policy?: {
    fail_closed_for_critical?: boolean;
    require_approval_for_network?: boolean;
    require_approval_for_package_install?: boolean;
  };
}

export interface PolicyResult {
  decision: PolicyDecision;
  reason: string;
  user_message: string;
  audit_event_required: boolean;
}

export interface TransparencyEvent {
  event_type: string;
  provider_host?: string;
  claimed_model?: string;
  request_hash?: string;
  response_hash?: string;
  tool_call_hash?: string;
  risk_state?: RiskState;
  policy_decision?: PolicyDecision;
  redaction_status?: "redacted" | "metadata_only" | "unknown";
  findings?: Finding[];
  metadata?: Record<string, unknown>;
}
