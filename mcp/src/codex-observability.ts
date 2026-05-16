import { createHash } from "node:crypto";
import { readFile, stat } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { defaultEventsPath } from "./events.js";
import { redactSecrets } from "./redaction.js";
import { hashSecretGrantCommand } from "./secret-grants.js";
import type { Finding, PolicyDecision, RiskState, TransparencyEvent } from "./types.js";
import { TOKENAUDITOR_VERSION } from "./version.js";

export interface DiagnoseCodexIntegrationInput {
  project_root?: string;
  config_path?: string;
  codex_home?: string;
  server_name?: string;
  server_version?: string;
}

export interface DiagnoseCodexIntegrationResult {
  server_version: string;
  package_version: string | undefined;
  package_root: string;
  codex_config: {
    path: string;
    exists: boolean;
    target_server: string;
    configured: boolean;
    matching_servers: RedactedCodexServerConfig[];
    launch?: CodexLaunchDiagnostic;
  };
  local_events: {
    project_root: string;
    events_path: string;
    exists: boolean;
  };
  warnings: string[];
  next_actions: string[];
}

interface CodexServerConfig {
  name: string;
  command?: string;
  args: string[];
  line: number;
}

interface RedactedCodexServerConfig {
  name: string;
  command?: string;
  args: string[];
  line: number;
}

interface CodexLaunchDiagnostic {
  mode: "local_dist" | "npx_package" | "package_bin" | "unknown";
  update_behavior: string;
  entrypoint_path?: string;
  entrypoint_exists?: boolean;
  entrypoint_package_version?: string;
  version_matches_running_server?: boolean;
}

export interface SummarizeLocalEventsInput {
  project_root?: string;
  events_path?: string;
  limit?: number;
  decision?: PolicyDecision;
  event_type?: string;
}

export interface SummarizeLocalEventsResult {
  events_path: string;
  events_path_exists: boolean;
  raw_events_included: false;
  total_events: number;
  matched_events: number;
  returned_events: number;
  invalid_event_lines: number;
  decisions: Record<string, number>;
  event_types: Record<string, number>;
  risk_states: Record<string, number>;
  redaction_statuses: Record<string, number>;
  latest_block_or_escalation?: EventSummary;
  secret_broker_lifecycle: {
    count: number;
    actions: Record<string, number>;
    latest_event?: EventSummary;
  };
  recent_events: EventSummary[];
  next_actions: string[];
}

interface StoredEvent extends TransparencyEvent {
  event_id?: string;
  created_at?: string;
}

interface EventSummary {
  event_id?: string;
  created_at?: string;
  event_type: string;
  policy_decision?: PolicyDecision;
  risk_state?: RiskState;
  redaction_status?: "redacted" | "metadata_only" | "unknown";
  provider_host?: string;
  claimed_model?: string;
  findings: Finding[];
  metadata_summary?: Record<string, unknown>;
}

export interface PlanSecretUseInput {
  project_root?: string;
  secret_source_path: string;
  env_var: string;
  intended_command: string;
  secret_id?: string;
  allowed_domains?: string[];
  ttl_days?: number;
}

export interface PlanSecretUseResult {
  project_root: string;
  secret_source_path: string;
  source_path_hash: string;
  env_var: string;
  secret_id: string;
  intended_command_hash: string;
  direct_secret_read: {
    decision: "block";
    reason: string;
  };
  recommended_path: "secret_broker";
  requires_user_confirmation: true;
  confirmation_text: string;
  commands: {
    grant_secret: string;
    dry_run: string;
    run_with_secret: string;
  };
  metadata_events: Array<{
    action: string;
    secret_value_read: boolean;
    secret_value_returned: boolean;
    executed?: boolean;
  }>;
  safety_properties: string[];
  secret_value_read_by_planner: false;
  warnings: string[];
}

export async function diagnoseCodexIntegration(
  input: DiagnoseCodexIntegrationInput = {}
): Promise<DiagnoseCodexIntegrationResult> {
  const packageRoot = resolvePackageRoot();
  const packageVersion = await readPackageVersion(packageRoot);
  const serverVersion = input.server_version ?? TOKENAUDITOR_VERSION;
  const serverName = input.server_name ?? "tokenauditor";
  const configPath = resolveCodexConfigPath(input);
  const projectRoot = path.resolve(input.project_root ?? process.cwd());
  const eventsPath = defaultEventsPath(projectRoot);
  const warnings: string[] = [];
  const nextActions: string[] = [];

  const configRead = await readOptionalFile(configPath);
  const servers = configRead.exists ? parseCodexMcpServers(configRead.content) : [];
  if (!configRead.exists) {
    warnings.push(`Codex config was not found at ${configPath}.`);
    nextActions.push("Add the TokenAuditor MCP server to Codex config, then restart Codex.");
  }

  const matchingServers = matchingTokenAuditorServers(servers, serverName);
  const exactServer = servers.find((server) => server.name === serverName);
  const selectedServer = exactServer ?? matchingServers[0];
  if (!selectedServer && configRead.exists) {
    warnings.push(`No Codex MCP server named "${serverName}" was found.`);
    nextActions.push(`Configure [mcp_servers.${serverName}] with npx or a local TokenAuditor dist path.`);
  }
  if (matchingServers.length > 1) {
    warnings.push("Multiple TokenAuditor-like MCP server entries were found; verify Codex is using the intended one.");
  }

  const launch = selectedServer
    ? await describeLaunch(selectedServer, serverVersion)
    : undefined;
  if (launch?.mode === "local_dist") {
    warnings.push(
      "Codex is pinned to a local dist entrypoint; npm latest will not update this Codex server automatically."
    );
    nextActions.push("After local source changes, run npm run build in mcp and restart Codex.");
  }
  if (launch?.entrypoint_exists === false) {
    warnings.push(`Configured TokenAuditor entrypoint does not exist: ${launch.entrypoint_path}.`);
    nextActions.push("Rebuild the MCP package or update the Codex config entrypoint path.");
  }
  if (launch?.version_matches_running_server === false) {
    warnings.push("The configured local package version does not match the running TokenAuditor server version.");
    nextActions.push("Rebuild/restart the local MCP server, or switch Codex config to the published npx package.");
  }
  if (launch?.mode === "npx_package") {
    nextActions.push("Restart Codex after package updates so the npx-launched MCP server is relaunched.");
  }

  const eventsPathExists = await fileExists(eventsPath);
  if (!eventsPathExists) {
    nextActions.push("No local TokenAuditor events file was found yet; run a roadside screen or append an event to create one.");
  }

  return {
    server_version: serverVersion,
    package_version: packageVersion,
    package_root: packageRoot,
    codex_config: {
      path: configPath,
      exists: configRead.exists,
      target_server: serverName,
      configured: Boolean(selectedServer),
      matching_servers: matchingServers.map(redactServerConfig),
      launch
    },
    local_events: {
      project_root: projectRoot,
      events_path: eventsPath,
      exists: eventsPathExists
    },
    warnings: unique(warnings),
    next_actions: unique(nextActions)
  };
}

export async function summarizeLocalEvents(
  input: SummarizeLocalEventsInput = {}
): Promise<SummarizeLocalEventsResult> {
  const projectRoot = path.resolve(input.project_root ?? process.cwd());
  const eventsPath = path.resolve(input.events_path ?? defaultEventsPath(projectRoot));
  const limit = clampInteger(input.limit ?? 20, 1, 200);
  const { events, invalidEventLines, exists } = await readStoredEvents(eventsPath);
  const filtered = events.filter((event) => {
    if (input.decision && event.policy_decision !== input.decision) {
      return false;
    }
    if (input.event_type && event.event_type !== input.event_type) {
      return false;
    }
    return true;
  });
  const recentEvents = filtered.slice(-limit).reverse().map(toEventSummary);
  const secretLifecycleEvents = filtered.filter((event) => event.event_type === "secret_broker_lifecycle");
  const latestEscalation = [...filtered]
    .reverse()
    .find((event) => event.policy_decision === "block" || event.policy_decision === "require_approval");

  return {
    events_path: eventsPath,
    events_path_exists: exists,
    raw_events_included: false,
    total_events: events.length,
    matched_events: filtered.length,
    returned_events: recentEvents.length,
    invalid_event_lines: invalidEventLines,
    decisions: countBy(compactStrings(filtered.map((event) => event.policy_decision))),
    event_types: countBy(compactStrings(filtered.map((event) => event.event_type))),
    risk_states: countBy(compactStrings(filtered.map((event) => event.risk_state))),
    redaction_statuses: countBy(compactStrings(filtered.map((event) => event.redaction_status))),
    latest_block_or_escalation: latestEscalation ? toEventSummary(latestEscalation) : undefined,
    secret_broker_lifecycle: {
      count: secretLifecycleEvents.length,
      actions: countBy(compactStrings(secretLifecycleEvents.map((event) => stringMetadata(event.metadata?.action)))),
      latest_event: secretLifecycleEvents.length > 0 ? toEventSummary(secretLifecycleEvents[secretLifecycleEvents.length - 1]) : undefined
    },
    recent_events: recentEvents,
    next_actions: eventSummaryNextActions({ exists, invalidEventLines, events, filtered, latestEscalation })
  };
}

export function planSecretUse(input: PlanSecretUseInput): PlanSecretUseResult {
  const projectRoot = path.resolve(input.project_root ?? process.cwd());
  const sourcePath = path.resolve(input.secret_source_path);
  const envVar = input.env_var.trim();
  const command = input.intended_command.trim();
  assertEnvVarName(envVar);
  if (!command) {
    throw new Error("intended_command must not be empty.");
  }

  const secretId = sanitizeSecretId(input.secret_id ?? deriveSecretId(envVar));
  const ttlDays = input.ttl_days ?? 30;
  if (!Number.isInteger(ttlDays) || ttlDays <= 0) {
    throw new Error("ttl_days must be a positive integer when provided.");
  }
  const allowedDomains = unique((input.allowed_domains ?? []).map((domain) => domain.toLowerCase()).filter(Boolean));
  const commandHash = hashSecretGrantCommand(command);
  const sourcePathHash = hashString(sourcePath);
  const domainFlags = allowedDomains.flatMap((domain) => ["--allowed-domain", domain]);
  const commonRunArgs = [
    "tokenauditor-roadside",
    "run-with-secret",
    "--project-root",
    projectRoot,
    "--secret",
    secretId,
    ...domainFlags
  ];
  const runSuffix = ["--", command];

  return {
    project_root: projectRoot,
    secret_source_path: sourcePath,
    source_path_hash: sourcePathHash,
    env_var: envVar,
    secret_id: secretId,
    intended_command_hash: commandHash,
    direct_secret_read: {
      decision: "block",
      reason:
        "Directly reading a credential file exposes secret values to the agent. Use Secret Broker so the value is injected only into the child process."
    },
    recommended_path: "secret_broker",
    requires_user_confirmation: true,
    confirmation_text: `I authorize TokenAuditor to bind secret "${secretId}" from ${sourcePath} env ${envVar} to this exact command hash ${commandHash}. Do not print, store, or return the secret value.`,
    commands: {
      grant_secret: renderShellCommand([
        "tokenauditor-roadside",
        "grant-secret",
        "--project-root",
        projectRoot,
        "--secret",
        secretId,
        "--env",
        envVar,
        "--from-env-file",
        sourcePath,
        "--ttl-days",
        String(ttlDays),
        ...domainFlags,
        ...runSuffix
      ]),
      dry_run: renderShellCommand([...commonRunArgs, "--dry-run", "--json", ...runSuffix]),
      run_with_secret: renderShellCommand([...commonRunArgs, "--json", ...runSuffix])
    },
    metadata_events: [
      { action: "grant_created", secret_value_read: false, secret_value_returned: false },
      { action: "dry_run_checked", secret_value_read: false, secret_value_returned: false, executed: false },
      { action: "secret_injected", secret_value_read: true, secret_value_returned: false, executed: true }
    ],
    safety_properties: [
      "The planner does not read or stat the secret source file.",
      "The grant stores a source path and exact command hash, not the secret value.",
      "run-with-secret injects only the configured env var into the child process.",
      "Lifecycle events are metadata-only and should not include raw commands or secret values."
    ],
    secret_value_read_by_planner: false,
    warnings: secretUseWarnings(sourcePath, command, allowedDomains)
  };
}

function resolvePackageRoot(): string {
  return path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
}

function resolveCodexConfigPath(input: DiagnoseCodexIntegrationInput): string {
  if (input.config_path) {
    return path.resolve(input.config_path);
  }
  const codexHome = input.codex_home
    ? path.resolve(input.codex_home)
    : path.resolve(process.env.CODEX_HOME ?? path.join(os.homedir(), ".codex"));
  return path.join(codexHome, "config.toml");
}

async function readPackageVersion(packageRoot: string): Promise<string | undefined> {
  try {
    const raw = await readFile(path.join(packageRoot, "package.json"), "utf8");
    const parsed = JSON.parse(raw) as { version?: unknown };
    return typeof parsed.version === "string" ? parsed.version : undefined;
  } catch {
    return undefined;
  }
}

async function readOptionalFile(filePath: string): Promise<{ exists: boolean; content: string }> {
  try {
    return { exists: true, content: await readFile(filePath, "utf8") };
  } catch (error) {
    if (isNodeError(error) && error.code === "ENOENT") {
      return { exists: false, content: "" };
    }
    throw error;
  }
}

function parseCodexMcpServers(content: string): CodexServerConfig[] {
  const servers: CodexServerConfig[] = [];
  let current: CodexServerConfig | undefined;
  const lines = content.split(/\r?\n/);
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index];
    const sectionMatch = /^\s*\[mcp_servers\.([^\]]+)]\s*(?:#.*)?$/.exec(line);
    if (sectionMatch) {
      current = {
        name: unquoteTomlKey(sectionMatch[1].trim()),
        args: [],
        line: index + 1
      };
      servers.push(current);
      continue;
    }
    if (/^\s*\[[^\]]+]\s*(?:#.*)?$/.test(line)) {
      current = undefined;
      continue;
    }
    if (!current) {
      continue;
    }
    const commandMatch = /^\s*command\s*=\s*(.+?)\s*(?:#.*)?$/.exec(line);
    if (commandMatch) {
      current.command = parseTomlString(commandMatch[1]);
      continue;
    }
    const argsMatch = /^\s*args\s*=\s*(\[.*])\s*(?:#.*)?$/.exec(line);
    if (argsMatch) {
      current.args = parseTomlStringArray(argsMatch[1]);
    }
  }
  return servers;
}

function unquoteTomlKey(value: string): string {
  if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
    return value.slice(1, -1);
  }
  return value;
}

function parseTomlString(value: string): string {
  const trimmed = value.trim();
  if (trimmed.startsWith('"')) {
    const match = /^"((?:\\.|[^"])*)"/.exec(trimmed);
    if (match) {
      return JSON.parse(`"${match[1]}"`) as string;
    }
  }
  if (trimmed.startsWith("'")) {
    const match = /^'([^']*)'/.exec(trimmed);
    if (match) {
      return match[1];
    }
  }
  return trimmed.replace(/\s+#.*$/, "").trim();
}

function parseTomlStringArray(value: string): string[] {
  const result: string[] = [];
  const regex = /"((?:\\.|[^"])*)"|'([^']*)'/g;
  let match: RegExpExecArray | null;
  while ((match = regex.exec(value))) {
    if (match[1] !== undefined) {
      result.push(JSON.parse(`"${match[1]}"`) as string);
    } else {
      result.push(match[2] ?? "");
    }
  }
  return result;
}

function matchingTokenAuditorServers(servers: CodexServerConfig[], serverName: string): CodexServerConfig[] {
  return servers.filter((server) => {
    const haystack = `${server.name} ${server.command ?? ""} ${server.args.join(" ")}`.toLowerCase();
    return server.name === serverName || haystack.includes("tokenauditor");
  });
}

async function describeLaunch(server: CodexServerConfig, serverVersion: string): Promise<CodexLaunchDiagnostic> {
  const command = server.command ?? "";
  const commandBase = path.basename(command);
  const argText = server.args.join(" ");
  const localDistArg = server.args.find((arg) => /(?:^|[/\\])dist[/\\]src[/\\]server\.js$/.test(arg));
  const entrypointPath = localDistArg ? path.resolve(localDistArg) : undefined;
  const entrypointExists = entrypointPath ? await fileExists(entrypointPath) : undefined;
  const entrypointPackageVersion = entrypointPath ? await findPackageVersionForEntrypoint(entrypointPath) : undefined;
  const mode =
    localDistArg && (commandBase === "node" || command.endsWith("/node"))
      ? "local_dist"
      : /^(?:npx|npm|pnpm|yarn)$/.test(commandBase) && /tokenauditor/.test(argText)
        ? "npx_package"
        : /tokenauditor(?:-mcp)?$/.test(commandBase)
          ? "package_bin"
          : "unknown";

  return {
    mode,
    update_behavior: updateBehaviorFor(mode),
    entrypoint_path: entrypointPath,
    entrypoint_exists: entrypointExists,
    entrypoint_package_version: entrypointPackageVersion,
    version_matches_running_server: entrypointPackageVersion ? entrypointPackageVersion === serverVersion : undefined
  };
}

async function findPackageVersionForEntrypoint(entrypointPath: string): Promise<string | undefined> {
  let directory = path.dirname(entrypointPath);
  for (let depth = 0; depth < 5; depth += 1) {
    const version = await readPackageVersion(directory);
    if (version) {
      return version;
    }
    directory = path.dirname(directory);
  }
  return undefined;
}

function updateBehaviorFor(mode: CodexLaunchDiagnostic["mode"]): string {
  if (mode === "local_dist") {
    return "Pinned to a local built file. npm publish or npm latest changes do not affect this Codex server until the local source is rebuilt and Codex restarts.";
  }
  if (mode === "npx_package") {
    return "Launched through npm/npx. Restart the MCP client after package updates.";
  }
  if (mode === "package_bin") {
    return "Launched through an installed TokenAuditor bin. Update the installed package, then restart the MCP client.";
  }
  return "Unknown launch mode. Inspect the command and args before assuming update behavior.";
}

function redactServerConfig(server: CodexServerConfig): RedactedCodexServerConfig {
  return {
    name: server.name,
    command: server.command ? redactSecrets(server.command).text : undefined,
    args: server.args.map((arg) => redactSecrets(arg).text),
    line: server.line
  };
}

async function fileExists(filePath: string): Promise<boolean> {
  try {
    return (await stat(filePath)).isFile();
  } catch (error) {
    if (isNodeError(error) && error.code === "ENOENT") {
      return false;
    }
    throw error;
  }
}

async function readStoredEvents(eventsPath: string): Promise<{
  events: StoredEvent[];
  invalidEventLines: number;
  exists: boolean;
}> {
  const read = await readOptionalFile(eventsPath);
  if (!read.exists) {
    return { events: [], invalidEventLines: 0, exists: false };
  }
  const events: StoredEvent[] = [];
  let invalidEventLines = 0;
  for (const line of read.content.split(/\r?\n/).filter(Boolean)) {
    try {
      const parsed = JSON.parse(redactSecrets(line).text) as unknown;
      if (parsed && typeof parsed === "object") {
        events.push(parsed as StoredEvent);
      } else {
        invalidEventLines += 1;
      }
    } catch {
      invalidEventLines += 1;
    }
  }
  return { events, invalidEventLines, exists: true };
}

function toEventSummary(event: StoredEvent): EventSummary {
  return {
    event_id: event.event_id,
    created_at: event.created_at,
    event_type: event.event_type,
    policy_decision: event.policy_decision,
    risk_state: event.risk_state,
    redaction_status: event.redaction_status,
    provider_host: event.provider_host,
    claimed_model: event.claimed_model,
    findings: (event.findings ?? []).map(safeFinding),
    metadata_summary: metadataSummary(event)
  };
}

function safeFinding(finding: Finding): Finding {
  return {
    evidence_class: finding.evidence_class,
    severity: finding.severity,
    title: redactSecrets(finding.title).text,
    detail: redactSecrets(finding.detail).text
  };
}

function metadataSummary(event: StoredEvent): Record<string, unknown> | undefined {
  if (event.event_type !== "secret_broker_lifecycle" || !event.metadata) {
    return undefined;
  }
  return pickDefined({
    action: stringMetadata(event.metadata.action),
    secret_id: stringMetadata(event.metadata.secret_id),
    env_var: stringMetadata(event.metadata.env_var),
    command_hash: stringMetadata(event.metadata.command_hash),
    source_path_hash: stringMetadata(event.metadata.source_path_hash),
    secret_value_read: booleanMetadata(event.metadata.secret_value_read),
    secret_value_returned: booleanMetadata(event.metadata.secret_value_returned),
    raw_command_stored: booleanMetadata(event.metadata.raw_command_stored),
    executed: booleanMetadata(event.metadata.executed),
    exit_code: numberOrStringMetadata(event.metadata.exit_code)
  });
}

function eventSummaryNextActions(input: {
  exists: boolean;
  invalidEventLines: number;
  events: StoredEvent[];
  filtered: StoredEvent[];
  latestEscalation?: StoredEvent;
}): string[] {
  const actions: string[] = [];
  if (!input.exists) {
    actions.push("No local events file exists yet; run roadside_screen_tool_call or tokenauditor-roadside to create metadata evidence.");
  }
  if (input.events.length === 0 && input.exists) {
    actions.push("The local events file exists but has no valid events yet.");
  }
  if (input.invalidEventLines > 0) {
    actions.push("Invalid JSONL lines were skipped; inspect or rotate the local events file if this persists.");
  }
  if (input.latestEscalation?.policy_decision === "block") {
    actions.push("Review the latest block before retrying; use plan_secret_use for authorized secret use instead of direct credential-file reads.");
  } else if (input.latestEscalation?.policy_decision === "require_approval") {
    actions.push("A recent operation requires explicit user approval before execution.");
  }
  if (input.filtered.length === 0 && input.events.length > 0) {
    actions.push("No events matched the current filters; remove decision or event_type filters to inspect the full local summary.");
  }
  return unique(actions);
}

function deriveSecretId(envVar: string): string {
  const stripped = envVar.toLowerCase().replace(/(?:_api_key|_access_token|_token|_key|_secret)$/, "");
  return sanitizeSecretId(stripped || "secret");
}

function sanitizeSecretId(secretId: string): string {
  const cleaned = secretId.trim().toLowerCase().replace(/[^a-z0-9._-]+/g, "-").replace(/^-+|-+$/g, "");
  if (!cleaned) {
    throw new Error("secret_id must contain at least one letter, number, dot, underscore, or dash.");
  }
  return cleaned;
}

function assertEnvVarName(envVar: string): void {
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(envVar)) {
    throw new Error("env_var must be a valid environment variable name.");
  }
}

function secretUseWarnings(sourcePath: string, command: string, allowedDomains: string[]): string[] {
  const warnings: string[] = [];
  if (/\.(?:env|env\.local|env\.[A-Za-z0-9._-]+)$/.test(path.basename(sourcePath)) === false) {
    warnings.push("The source path does not look like a standard .env file; verify it is the intended local secret source.");
  }
  if (/\b(?:env|printenv|export|set)\b|\$[A-Za-z_][A-Za-z0-9_]*/.test(command)) {
    warnings.push("The intended command appears to reference environment output or variables; Secret Broker may block before reading the secret.");
  }
  if (allowedDomains.length === 0) {
    warnings.push("No allowed domains were provided; add --allowed-domain when the command is expected to call a known external API.");
  }
  return warnings;
}

function renderShellCommand(parts: string[]): string {
  return parts.map(shellQuote).join(" ");
}

function shellQuote(value: string): string {
  if (!value) {
    return "''";
  }
  if (/^[A-Za-z0-9_@%+=:,./-]+$/.test(value)) {
    return value;
  }
  return `'${value.replaceAll("'", "'\\''")}'`;
}

function hashString(value: string): string {
  return `sha256:${createHash("sha256").update(value).digest("hex")}`;
}

function countBy(values: string[]): Record<string, number> {
  const counts: Record<string, number> = {};
  for (const value of values) {
    counts[value] = (counts[value] ?? 0) + 1;
  }
  return counts;
}

function compactStrings(values: Array<string | undefined>): string[] {
  return values.filter((value): value is string => typeof value === "string" && value.length > 0);
}

function stringMetadata(value: unknown): string | undefined {
  return typeof value === "string" ? redactSecrets(value).text : undefined;
}

function booleanMetadata(value: unknown): boolean | undefined {
  return typeof value === "boolean" ? value : undefined;
}

function numberOrStringMetadata(value: unknown): number | string | undefined {
  if (typeof value === "number") {
    return value;
  }
  if (typeof value === "string") {
    return redactSecrets(value).text;
  }
  return undefined;
}

function pickDefined(input: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(Object.entries(input).filter(([, value]) => value !== undefined));
}

function clampInteger(value: number, min: number, max: number): number {
  if (!Number.isFinite(value)) {
    return min;
  }
  return Math.max(min, Math.min(max, Math.trunc(value)));
}

function unique(values: string[]): string[] {
  return [...new Set(values)];
}

function isNodeError(error: unknown): error is NodeJS.ErrnoException {
  return Boolean(error && typeof error === "object" && "code" in error);
}
