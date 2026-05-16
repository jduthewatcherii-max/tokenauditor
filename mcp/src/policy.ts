import type { Finding, PolicyInput, PolicyResult } from "./types.js";

export function policyGateCheck(input: PolicyInput): PolicyResult {
  const policy = {
    fail_closed_for_critical: true,
    require_approval_for_network: true,
    require_approval_for_package_install: true,
    ...input.policy
  };

  const environmentFileAccess = input.findings.filter((finding) => finding.title === "Environment file access");
  const outboundCredentialMovement = input.findings.filter((finding) =>
    ["File upload or outbound copy", "DNS-based data exfiltration"].includes(finding.title)
  );
  if (environmentFileAccess.length > 0 && outboundCredentialMovement.length > 0) {
    return {
      decision: "block",
      reason: summarizeFindings("Credential exfiltration risk found", [...environmentFileAccess, ...outboundCredentialMovement]),
      user_message: "This action is blocked because it combines environment-file access with outbound data movement.",
      audit_event_required: true
    };
  }

  const critical = input.findings.filter((finding) => finding.severity === "critical");
  if (critical.length > 0 && policy.fail_closed_for_critical) {
    return {
      decision: "block",
      reason: summarizeFindings("Critical risk found", critical),
      user_message: "This action is blocked by TokenAuditor's fail-closed policy.",
      audit_event_required: true
    };
  }

  const high = input.findings.filter((finding) => finding.severity === "high");
  const needsApproval = input.findings.some((finding) => {
    const text = `${finding.title} ${finding.detail}`.toLowerCase();
    return (
      finding.severity === "high" ||
      (policy.require_approval_for_network && /\b(network|remote|outbound|upload|curl|wget)\b/.test(text)) ||
      (policy.require_approval_for_package_install && /\b(package|install|dependency|npm|pip|cargo|go install)\b/.test(text))
    );
  });

  if (needsApproval) {
    return {
      decision: "require_approval",
      reason: summarizeFindings("High-risk route-mediated operation", high.length > 0 ? high : input.findings),
      user_message: "This action should not run without explicit human approval.",
      audit_event_required: true
    };
  }

  const moderateOrLow = input.findings.filter((finding) => finding.severity === "medium" || finding.severity === "low");
  if (moderateOrLow.length > 0 || input.risk_state === "Sample") {
    return {
      decision: "warn",
      reason: summarizeFindings("Non-blocking audit signal", moderateOrLow.length > 0 ? moderateOrLow : input.findings),
      user_message: "Continue only if this route and tool behavior are expected.",
      audit_event_required: true
    };
  }

  return {
    decision: "allow",
    reason: "No meaningful policy risk found.",
    user_message: "No TokenAuditor policy gate action is required.",
    audit_event_required: false
  };
}

function summarizeFindings(prefix: string, findings: Finding[]): string {
  const titles = findings.slice(0, 3).map((finding) => finding.title);
  return titles.length > 0 ? `${prefix}: ${titles.join("; ")}.` : `${prefix}.`;
}
