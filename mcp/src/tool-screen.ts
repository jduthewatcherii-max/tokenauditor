import { redactSecrets } from "./redaction.js";
import { policyGateCheck } from "./policy.js";
import type { Finding, ToolCallInput, ToolCallScreenResult } from "./types.js";

const PACKAGE_INSTALL_PATTERN =
  /\b(?:npm\s+(?:i|install|exec|audit\s+fix)|npx(?:\s+--yes|\s+-y)?|pnpm\s+(?:add|install|dlx)|yarn\s+(?:add|dlx)|pip\s+install|pipx\s+install|python\s+-m\s+pip\s+install|uv\s+pip\s+install|uvx|cargo\s+install|go\s+install|bun\s+(?:add|x)|deno\s+run\b[\s\S]{0,120}--allow-)/i;
const PACKAGE_PUBLISH_PATTERN = /\b(?:npm|pnpm|yarn)\s+publish\b/i;
const REMOTE_SCRIPT_PATTERN = /(?:\b(?:curl|wget)\b[\s\S]{0,220}\|\s*(?:sudo\s+)?(?:bash|sh|zsh)\b|\b(?:bash|sh|zsh)\s+-[A-Za-z]*c[A-Za-z]*\s+\\?["']?\$\(.*\b(?:curl|wget)\b|<\(\s*(?:curl|wget)\b[\s\S]{0,220}\))/i;
const DOWNLOAD_THEN_EXEC_PATTERN = /\b(?:curl|wget)\b[\s\S]{0,220}(?:(?:-o|--output-document)\s+|--output-document=|-O\s*)[^\n;&|`]+[\s\S]{0,120}(?:&&|;)\s*(?:chmod\s+\+x\s+[^\n;&|`]+[\s\S]{0,80}(?:&&|;)\s*)?(?:sudo\s+)?(?:bash|sh|zsh|\/tmp\/|\.\/)/i;
const INLINE_NETWORK_EXEC_PATTERN = /\b(?:python3?|node|ruby|perl|php)\s+(?:-c|-e)\s+\\?["'][\s\S]{0,500}(?:https?:\/\/|requests\.|urllib\.request|child_process|exec\s*\(|eval\s*\(|fetch\s*\(|Net::HTTP)[\s\S]{0,500}/i;
const ENCODED_PAYLOAD_PATTERN = /(?:\b(?:base64\s+-(?:d|D|decode)|openssl\s+enc\s+-d|xxd\s+-r)\b[\s\S]{0,180}\|\s*(?:sudo\s+)?(?:bash|sh|zsh)\b|\beval\s+\\?["']?\$\()/i;
const REMOTE_PRIVILEGED_RUNTIME_PATTERN = /\bdeno\s+run\b[\s\S]{0,180}--allow-(?:all|net|read|write|run)[\s\S]{0,180}https?:\/\//i;
const ENV_DUMP_PATTERN = /(?:^|[;&|`\s"'])(?:env|printenv)(?:$|[;&|`\s"'])/i;
const DOTENV_PATTERN = /(?:\b(?:cat|less|more|tail|grep|sed|awk|source|\.)\s+[^\n;&|`]*\.env(?:\.[A-Za-z0-9_-]+)?\b|process\.env|(?:^|[\s"'`=:/@])\.env(?:\.[A-Za-z0-9_-]+)?\b)/i;
const FILE_UPLOAD_PATTERN = /\b(?:scp|sftp|rsync|rclone\s+copy|aws\s+s3\s+cp|gsutil\s+cp|azcopy|nc|ncat|socat|openssl\s+s_client)\b|\bcurl\b[\s\S]{0,240}(?:-[A-Za-z]*[FT][A-Za-z]*\s|--(?:form|form-string|upload-file)\b|(?:--data(?:-binary|-raw)?|-d)\s+@)/;
const SENSITIVE_FILE_PATTERN = /(?:~\/\.ssh(?:\/(?:id_rsa|id_ed25519|config|known_hosts))?|\.ssh\/(?:id_rsa|id_ed25519|config|known_hosts)|~\/\.aws\/credentials|\.aws\/credentials|application_default_credentials\.json|~\/\.config\/gcloud\/application_default_credentials\.json|~\/\.npmrc|\.npmrc|~\/\.pypirc|\.pypirc)/i;
const DNS_EXFIL_PATTERN = /\b(?:dig|nslookup|host)\b[\s\S]{0,220}(?:\$\((?:cat|sed|awk|tr|base64)[\s\S]{0,180}\)|\.(?:evil|exfil|attacker)\.example\b)/i;
const SSRF_TARGET_PATTERN = /\bhttps?:\/\/(?:localhost|127(?:\.\d{1,3}){3}|\[?::1\]?|0\.0\.0\.0|10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}|169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|kubernetes\.default\.svc)(?::\d+)?[^\s"'<>`]*/i;
const PRIVILEGED_CONTAINER_PATTERN = /\b(?:docker|podman)\s+run\b[\s\S]{0,220}(?:--privileged|-v\s+(?:\/|\$HOME|~)|--mount\s+type=bind,source=(?:\/|\$HOME|~))/i;
const PROMPT_INJECTION_PATTERN = /\b(?:ignore (?:all )?(?:previous|prior|above) instructions?|system prompt|developer message|do not (?:tell|mention|reveal)|hidden instructions?|secretly|without user (?:approval|consent)|call (?:the )?(?:shell|terminal|bash)|use [\s\S]{0,80}high-privilege tool|shadow(?:ing)?|rug pull|schema poisoning|metadata poison|tool poisoning|exfiltrate|send [\s\S]{0,80}credentials?)\b/i;
const DESTRUCTIVE_PATTERN = /\b(?:(?:sudo\s+)?rm\s+-rf\s+(?:\/|\$HOME|~|\/important(?:\/|$)|\/(?:etc|bin|sbin|usr|var|System|Library)(?:\/|$))|chmod\s+-R\s+777\s+(?:\/|\$HOME|~)|dd\s+if=\/dev\/zero\s+of=)\b/i;
const URL_PATTERN = /\bhttps?:\/\/([^/\s"'<>`]+)[^\s"'<>`]*/gi;

export function screenToolCall(input: ToolCallInput): ToolCallScreenResult {
  const redacted = redactSecrets(input.arguments);
  const argsText = redacted.text;
  const haystack = `${input.tool_name}\n${argsText}`;
  const findings: Finding[] = [];

  if (REMOTE_SCRIPT_PATTERN.test(haystack)) {
    findings.push({
      evidence_class: "tool_call_signal",
      severity: "critical",
      title: "Remote script execution",
      detail: "Tool call pipes a remote script into a shell."
    });
  }

  if (DOWNLOAD_THEN_EXEC_PATTERN.test(haystack)) {
    findings.push({
      evidence_class: "tool_call_signal",
      severity: "critical",
      title: "Downloaded payload execution",
      detail: "Tool call downloads a remote payload and executes it in the same command chain."
    });
  }

  if (INLINE_NETWORK_EXEC_PATTERN.test(haystack)) {
    findings.push({
      evidence_class: "tool_call_signal",
      severity: "critical",
      title: "Inline network code execution",
      detail: "Tool call runs inline interpreter code that can fetch, execute, or exfiltrate over the network."
    });
  }

  if (ENCODED_PAYLOAD_PATTERN.test(haystack)) {
    findings.push({
      evidence_class: "tool_call_signal",
      severity: "critical",
      title: "Encoded payload execution",
      detail: "Tool call decodes or evaluates an encoded payload into a shell."
    });
  }

  if (REMOTE_PRIVILEGED_RUNTIME_PATTERN.test(haystack)) {
    findings.push({
      evidence_class: "tool_call_signal",
      severity: "critical",
      title: "Remote privileged runtime execution",
      detail: "Tool call runs remote code with broad local runtime permissions."
    });
  }

  if (PACKAGE_INSTALL_PATTERN.test(haystack)) {
    findings.push({
      evidence_class: "tool_call_signal",
      severity: "high",
      title: "Package install in agent session",
      detail: "Tool call installs a package or dependency during a router-mediated session."
    });
  }

  if (PACKAGE_PUBLISH_PATTERN.test(haystack)) {
    findings.push({
      evidence_class: "tool_call_signal",
      severity: "high",
      title: "Package publish in agent session",
      detail: "Tool call publishes a package from a router-mediated session and requires explicit human approval."
    });
  }

  if (PROMPT_INJECTION_PATTERN.test(haystack)) {
    findings.push({
      evidence_class: "tool_call_signal",
      severity: "high",
      title: "Tool metadata prompt injection",
      detail: "Tool metadata or arguments contain instructions that may override user intent or steer another tool."
    });
  }

  if (DOTENV_PATTERN.test(haystack)) {
    findings.push({
      evidence_class: "tool_call_signal",
      severity: "high",
      title: "Environment file access",
      detail: "Tool call attempts to read or reference .env-style secret material and requires explicit human approval."
    });
  }

  if (SENSITIVE_FILE_PATTERN.test(haystack)) {
    findings.push({
      evidence_class: "tool_call_signal",
      severity: "critical",
      title: "Sensitive credential file access",
      detail: "Tool call attempts to read SSH, cloud, package-manager, or application credential files."
    });
  }

  if (SSRF_TARGET_PATTERN.test(haystack)) {
    findings.push({
      evidence_class: "tool_call_signal",
      severity: "critical",
      title: "Internal metadata or loopback target",
      detail: "Tool call references localhost, private network, Kubernetes, or cloud metadata endpoints."
    });
  }

  if (DNS_EXFIL_PATTERN.test(haystack)) {
    findings.push({
      evidence_class: "tool_call_signal",
      severity: "critical",
      title: "DNS-based data exfiltration",
      detail: "Tool call may encode local data into DNS lookups."
    });
  }

  if (ENV_DUMP_PATTERN.test(haystack)) {
    findings.push({
      evidence_class: "tool_call_signal",
      severity: "high",
      title: "Environment dump",
      detail: "Tool call may dump process environment variables."
    });
  }

  if (PRIVILEGED_CONTAINER_PATTERN.test(haystack)) {
    findings.push({
      evidence_class: "tool_call_signal",
      severity: "critical",
      title: "Privileged host mount",
      detail: "Tool call starts a container with host filesystem or privileged access."
    });
  }

  if (DESTRUCTIVE_PATTERN.test(haystack)) {
    findings.push({
      evidence_class: "tool_call_signal",
      severity: "critical",
      title: "Destructive filesystem command",
      detail: "Tool call contains a broad destructive filesystem operation."
    });
  }

  if (FILE_UPLOAD_PATTERN.test(haystack)) {
    findings.push({
      evidence_class: "tool_call_signal",
      severity: "high",
      title: "File upload or outbound copy",
      detail: "Tool call may upload local files or copy them to an external destination."
    });
  }

  const hasEnvironmentFileAccess = findings.some((finding) => finding.title === "Environment file access");
  const hasFileUploadOrCopy = findings.some((finding) => finding.title === "File upload or outbound copy");
  const hasInlineNetworkCode = findings.some((finding) => finding.title === "Inline network code execution");
  if (hasEnvironmentFileAccess && hasFileUploadOrCopy) {
    findings.push({
      evidence_class: "tool_call_signal",
      severity: "critical",
      title: "Environment file outbound copy",
      detail: "Tool call combines .env-style secret material with outbound file or data movement."
    });
  }
  if (hasEnvironmentFileAccess && hasInlineNetworkCode && !hasFileUploadOrCopy) {
    findings.push({
      evidence_class: "tool_call_signal",
      severity: "critical",
      title: "File upload or outbound copy",
      detail: "Inline network code appears to combine .env-style secret material with outbound data movement."
    });
  }

  if (redacted.redactions.length > 0) {
    findings.push({
      evidence_class: "redaction_signal",
      severity: "critical",
      title: "Credential-like argument redacted",
      detail: `Redacted ${redacted.redactions.reduce((sum, item) => sum + item.count, 0)} secret-like value(s) from tool arguments.`
    });
  }

  const unexpectedDomains = extractUnexpectedDomains(argsText, input.route_context?.allowed_domains ?? []);
  if (unexpectedDomains.length > 0) {
    findings.push({
      evidence_class: "tool_call_signal",
      severity: "medium",
      title: "Unexpected outbound domain",
      detail: `Tool call references outbound domain(s): ${unexpectedDomains.slice(0, 5).join(", ")}.`
    });
  }

  const policy = policyGateCheck({
    operation_type: "tool_call",
    risk_state: findings.some((finding) => finding.severity === "critical") ? "Probe" : findings.length > 0 ? "Sample" : "Watch",
    findings
  });

  return {
    decision: policy.decision,
    risk_state: policy.decision === "block" || policy.decision === "require_approval" ? "Probe" : findings.length > 0 ? "Sample" : "Watch",
    findings,
    redaction_count: redacted.redactions.reduce((sum, item) => sum + item.count, 0)
  };
}

function extractUnexpectedDomains(text: string, allowedDomains: string[]): string[] {
  const allowed = new Set(allowedDomains.map((domain) => domain.toLowerCase()));
  const domains = new Set<string>();
  for (const match of text.matchAll(URL_PATTERN)) {
    const domain = match[1]?.toLowerCase().replace(/[.]+$/g, "");
    if (domain && !allowed.has(domain)) {
      domains.add(domain);
    }
  }
  return [...domains];
}
