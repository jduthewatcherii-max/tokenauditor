#!/usr/bin/env node

import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { realpathSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { appendTransparencyEvent } from "./events.js";
import { roadsideScreenToolCall, type PublicSamplingDecision } from "./roadside-screen.js";
import {
  loadSecretEnvironment,
  loadSecretGrantForCommand,
  type SecretGrantMetadata,
  upsertSecretGrant
} from "./secret-grants.js";
import type { Finding, PolicyDecision, RiskState } from "./types.js";

export interface RoadsideOptions {
  projectRoot: string;
  command: string;
  dryRun: boolean;
  allowEscalated: boolean;
  json: boolean;
  eventsPath?: string;
  reportPath?: string;
  providerHost?: string;
  claimedModel?: string;
  allowedDomains: string[];
  executionEnv?: NodeJS.ProcessEnv;
}

export interface RoadsideResult {
  executed: boolean;
  exit_code: number;
  decision: PolicyDecision;
  risk_state: RiskState;
  sampling: PublicSamplingDecision;
  event_path?: string;
  report_path?: string;
  findings: Finding[];
}

export interface SecretGrantOptions {
  projectRoot: string;
  secretId: string;
  envVar: string;
  sourceEnvFile: string;
  command: string;
  ttlDays?: number;
  noExpiry: boolean;
  json: boolean;
  allowedDomains: string[];
}

export interface SecretGrantCliResult {
  created: boolean;
  path: string;
  grant: SecretGrantMetadata;
  command_bound: true;
  secret_value_read: false;
  event_path?: string;
}

export interface SecretRunOptions extends RoadsideOptions {
  secretId: string;
}

export interface SecretRunResult extends RoadsideResult {
  secret_broker: {
    secret_id: string;
    env_var: string;
    command_bound: true;
    secret_value_returned: false;
    expires_at?: string;
    lifecycle_event_path?: string;
  };
}

async function main(): Promise<void> {
  const rawArgs = process.argv.slice(2);
  if (rawArgs[0] === "grant-secret") {
    const options = parseSecretGrantArgs(rawArgs.slice(1));
    const result = await grantSecretForCommand(options);
    if (options.json) {
      process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    } else {
      process.stdout.write(renderSecretGrantSummary(result));
    }
    return;
  }
  if (rawArgs[0] === "run-with-secret") {
    const options = parseSecretRunArgs(rawArgs.slice(1));
    const result = await runRoadsideWithSecret(options);
    if (options.json) {
      process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    } else {
      process.stderr.write(renderHumanSummary(result));
    }
    process.exitCode = result.exit_code;
    return;
  }

  const options = parseRoadsideArgs(rawArgs);
  const result = await runRoadsideAudit(options);

  if (options.json) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  } else {
    process.stderr.write(renderHumanSummary(result));
  }

  process.exitCode = result.exit_code;
}

export async function runRoadsideAudit(options: RoadsideOptions): Promise<RoadsideResult> {
  const audit = await screenRoadsideCommand(options);

  const blockedExit = exitCodeForBlockedDecision(audit.decision, options);
  if (blockedExit !== 0 || options.dryRun) {
    return {
      executed: false,
      exit_code: blockedExit,
      decision: audit.decision,
      risk_state: audit.risk_state,
      sampling: audit.sampling,
      event_path: audit.event_path,
      report_path: audit.report_path,
      findings: audit.findings
    };
  }

  const childExitCode = await executeCommand(options.command, options.projectRoot, options.executionEnv);
  return {
    executed: true,
    exit_code: childExitCode,
    decision: audit.decision,
    risk_state: audit.risk_state,
    sampling: audit.sampling,
    event_path: audit.event_path,
    report_path: audit.report_path,
    findings: audit.findings
  };
}

export async function grantSecretForCommand(options: SecretGrantOptions): Promise<SecretGrantCliResult> {
  const result = await upsertSecretGrant({
    projectRoot: options.projectRoot,
    secretId: options.secretId,
    envVar: options.envVar,
    sourceEnvFile: options.sourceEnvFile,
    command: options.command,
    allowedDomains: options.allowedDomains,
    ttlDays: options.ttlDays,
    noExpiry: options.noExpiry
  });
  const lifecycleEvent = await appendSecretBrokerLifecycleEvent({
    projectRoot: options.projectRoot,
    action: "grant_created",
    secretId: options.secretId,
    envVar: options.envVar,
    commandHash: result.grant.command_hash,
    allowedDomains: result.grant.allowed_domains,
    expiresAt: result.grant.expires_at,
    sourcePath: options.sourceEnvFile,
    decision: "allow",
    riskState: "Watch",
    secretValueRead: false,
    secretValueReturned: false,
    executed: false,
    findings: [
      {
        evidence_class: "policy_signal",
        severity: "low",
        title: "Secret broker grant created",
        detail: "A project-scoped secret broker grant was created without reading the secret value."
      }
    ]
  });

  return {
    created: true,
    path: result.path,
    grant: result.grant,
    command_bound: true,
    secret_value_read: false,
    event_path: lifecycleEvent.path
  };
}

export async function runRoadsideWithSecret(options: SecretRunOptions): Promise<SecretRunResult> {
  const grant = await loadSecretGrantForCommand({
    projectRoot: options.projectRoot,
    secretId: options.secretId,
    command: options.command
  });
  const mergedOptions = {
    ...options,
    allowedDomains: uniqueStrings([...grant.allowed_domains, ...options.allowedDomains])
  };
  const audit = await screenRoadsideCommand({
    ...mergedOptions,
    eventType: "roadside_secret_broker_screen"
  });
  const broker = {
    secret_id: grant.id,
    env_var: grant.env_var,
    command_bound: true as const,
    secret_value_returned: false as const,
    expires_at: grant.expires_at,
    lifecycle_event_path: undefined as string | undefined
  };
  const brokerBlockFinding = secretBrokerBlockFinding(options.command, grant.env_var, audit.findings);
  const effectiveAudit = brokerBlockFinding
    ? {
        ...audit,
        decision: "block" as PolicyDecision,
        risk_state: "Probe" as RiskState,
        findings: [...audit.findings, brokerBlockFinding]
      }
    : audit;

  const blockedExit = exitCodeForBlockedDecision(effectiveAudit.decision, options);
  if (blockedExit !== 0 || options.dryRun) {
    const lifecycleEvent = await appendSecretBrokerLifecycleEvent({
      projectRoot: options.projectRoot,
      action: blockedExit !== 0 ? "blocked_before_secret_read" : "dry_run_checked",
      secretId: grant.id,
      envVar: grant.env_var,
      commandHash: grant.command_hash,
      allowedDomains: mergedOptions.allowedDomains,
      expiresAt: grant.expires_at,
      sourcePath: grant.source.path,
      decision: effectiveAudit.decision,
      riskState: effectiveAudit.risk_state,
      secretValueRead: false,
      secretValueReturned: false,
      executed: false,
      exitCode: blockedExit,
      findings: lifecycleFindingsForSecretBroker(
        blockedExit !== 0 ? "Secret broker blocked before secret read" : "Secret broker dry-run checked",
        blockedExit !== 0
          ? "Secret broker command was blocked before TokenAuditor read or injected the secret."
          : "Secret broker grant and command were checked without reading or injecting the secret.",
        blockedExit !== 0 ? "critical" : "low",
        effectiveAudit.findings
      )
    });
    broker.lifecycle_event_path = lifecycleEvent.path;
    return {
      executed: false,
      exit_code: blockedExit,
      decision: effectiveAudit.decision,
      risk_state: effectiveAudit.risk_state,
      sampling: effectiveAudit.sampling,
      event_path: effectiveAudit.event_path,
      report_path: effectiveAudit.report_path,
      findings: effectiveAudit.findings,
      secret_broker: broker
    };
  }

  const secretEnv = await loadSecretEnvironment(grant);
  const childExitCode = await executeCommand(options.command, options.projectRoot, {
    ...process.env,
    ...secretEnv
  });
  const lifecycleEvent = await appendSecretBrokerLifecycleEvent({
    projectRoot: options.projectRoot,
    action: "secret_injected",
    secretId: grant.id,
    envVar: grant.env_var,
    commandHash: grant.command_hash,
    allowedDomains: mergedOptions.allowedDomains,
    expiresAt: grant.expires_at,
    sourcePath: grant.source.path,
    decision: effectiveAudit.decision,
    riskState: effectiveAudit.risk_state,
    secretValueRead: true,
    secretValueReturned: false,
    executed: true,
    exitCode: childExitCode,
    findings: [
      {
        evidence_class: "policy_signal",
        severity: childExitCode === 0 ? "low" : "medium",
        title: "Secret broker injected secret into child process",
        detail: `TokenAuditor injected one granted env var into the child process and did not return the secret value; child_exit_code=${childExitCode}.`
      }
    ]
  });
  broker.lifecycle_event_path = lifecycleEvent.path;
  return {
    executed: true,
    exit_code: childExitCode,
    decision: effectiveAudit.decision,
    risk_state: effectiveAudit.risk_state,
    sampling: effectiveAudit.sampling,
    event_path: effectiveAudit.event_path,
    report_path: effectiveAudit.report_path,
    findings: effectiveAudit.findings,
    secret_broker: broker
  };
}

async function screenRoadsideCommand(
  options: Pick<
    RoadsideOptions,
    "allowedDomains" | "claimedModel" | "command" | "eventsPath" | "projectRoot" | "providerHost" | "reportPath"
  > & { eventType?: string }
) {
  return await roadsideScreenToolCall({
    tool_name: "shell",
    arguments: { cmd: options.command },
    project_root: options.projectRoot,
    events_path: options.eventsPath,
    output_path: options.reportPath,
    event_type: options.eventType,
    route_context: {
      provider_host: options.providerHost,
      claimed_model: options.claimedModel,
      allowed_domains: options.allowedDomains
    }
  });
}

function secretBrokerBlockFinding(command: string, envVar: string, findings: Finding[]): Finding | undefined {
  if (commandReferencesEnvVar(command, envVar)) {
    return {
      evidence_class: "policy_signal",
      severity: "critical",
      title: "Secret broker command references granted env var",
      detail: "Secret broker commands must receive secrets by child-process env injection, not shell interpolation or direct env-var references."
    };
  }
  if (findings.length > 0) {
    return {
      evidence_class: "policy_signal",
      severity: "critical",
      title: "Secret broker blocked risky command",
      detail: "Secret broker execution requires a clean roadside screen before a secret is injected into the child process."
    };
  }
  return undefined;
}

async function appendSecretBrokerLifecycleEvent(input: {
  projectRoot: string;
  action: "grant_created" | "dry_run_checked" | "blocked_before_secret_read" | "secret_injected";
  secretId: string;
  envVar: string;
  commandHash: string;
  allowedDomains: string[];
  expiresAt?: string;
  sourcePath: string;
  decision: PolicyDecision;
  riskState: RiskState;
  secretValueRead: boolean;
  secretValueReturned: boolean;
  executed: boolean;
  exitCode?: number;
  findings: Finding[];
}) {
  return await appendTransparencyEvent({
    project_root: input.projectRoot,
    event: {
      event_type: "secret_broker_lifecycle",
      risk_state: input.riskState,
      policy_decision: input.decision,
      redaction_status: "metadata_only",
      findings: input.findings,
      metadata: {
        action: input.action,
        secret_id: input.secretId,
        env_var: input.envVar,
        command_hash: input.commandHash,
        allowed_domains: uniqueStrings(input.allowedDomains),
        expires_at: input.expiresAt ?? null,
        source_type: "env_file",
        source_path_hash: hashMetadataValue(path.resolve(input.sourcePath)),
        secret_value_read: input.secretValueRead,
        secret_value_returned: input.secretValueReturned,
        raw_command_stored: false,
        executed: input.executed,
        exit_code: input.exitCode ?? null
      }
    }
  });
}

function lifecycleFindingsForSecretBroker(title: string, detail: string, severity: Finding["severity"], findings: Finding[]): Finding[] {
  return [
    {
      evidence_class: "policy_signal",
      severity,
      title,
      detail
    },
    ...findings
  ];
}

function hashMetadataValue(value: string): string {
  return `sha256:${createHash("sha256").update(value).digest("hex")}`;
}

function commandReferencesEnvVar(command: string, envVar: string): boolean {
  const escaped = escapeRegex(envVar);
  return new RegExp(`(?:\\$\\{?${escaped}\\}?|\\b${escaped}\\b)`).test(command);
}

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function parseRoadsideArgs(args: string[]): RoadsideOptions {
  let projectRoot = process.cwd();
  let dryRun = false;
  let allowEscalated = false;
  let json = false;
  let eventsPath: string | undefined;
  let reportPath: string | undefined;
  let providerHost: string | undefined;
  let claimedModel: string | undefined;
  const allowedDomains: string[] = [];
  const commandParts: string[] = [];
  let afterSeparator = false;

  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (afterSeparator) {
      commandParts.push(arg);
      continue;
    }
    if (arg === "--") {
      afterSeparator = true;
      continue;
    }
    if (arg === "--help" || arg === "-h") {
      process.stdout.write(helpText());
      process.exit(0);
    }
    if (arg === "--dry-run") {
      dryRun = true;
      continue;
    }
    if (arg === "--allow") {
      allowEscalated = true;
      continue;
    }
    if (arg === "--json") {
      json = true;
      continue;
    }
    if (arg === "--project-root") {
      projectRoot = requiredValue(args, ++index, arg);
      continue;
    }
    if (arg === "--events-path") {
      eventsPath = requiredValue(args, ++index, arg);
      continue;
    }
    if (arg === "--report") {
      reportPath = requiredValue(args, ++index, arg);
      continue;
    }
    if (arg === "--provider-host") {
      providerHost = requiredValue(args, ++index, arg);
      continue;
    }
    if (arg === "--claimed-model") {
      claimedModel = requiredValue(args, ++index, arg);
      continue;
    }
    if (arg === "--allowed-domain") {
      allowedDomains.push(requiredValue(args, ++index, arg));
      continue;
    }
    commandParts.push(arg);
  }

  const command = commandFromParts(commandParts);
  if (!command) {
    throw new Error("Missing command. Use: tokenauditor-roadside -- <command>");
  }

  return {
    projectRoot: path.resolve(projectRoot),
    command,
    dryRun,
    allowEscalated,
    json,
    eventsPath,
    reportPath,
    providerHost,
    claimedModel,
    allowedDomains
  };
}

export function parseSecretGrantArgs(args: string[]): SecretGrantOptions {
  let projectRoot = process.cwd();
  let secretId = "";
  let envVar = "";
  let sourceEnvFile = "";
  let ttlDays: number | undefined;
  let noExpiry = false;
  let json = false;
  const allowedDomains: string[] = [];
  const commandParts: string[] = [];
  let afterSeparator = false;

  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (afterSeparator) {
      commandParts.push(arg);
      continue;
    }
    if (arg === "--") {
      afterSeparator = true;
      continue;
    }
    if (arg === "--help" || arg === "-h") {
      process.stdout.write(secretGrantHelpText());
      process.exit(0);
    }
    if (arg === "--project-root") {
      projectRoot = requiredValue(args, ++index, arg);
      continue;
    }
    if (arg === "--secret") {
      secretId = requiredValue(args, ++index, arg);
      continue;
    }
    if (arg === "--env") {
      envVar = requiredValue(args, ++index, arg);
      continue;
    }
    if (arg === "--from-env-file") {
      sourceEnvFile = requiredValue(args, ++index, arg);
      continue;
    }
    if (arg === "--ttl-days") {
      ttlDays = parsePositiveInteger(requiredValue(args, ++index, arg), arg);
      continue;
    }
    if (arg === "--no-expiry") {
      noExpiry = true;
      continue;
    }
    if (arg === "--json") {
      json = true;
      continue;
    }
    if (arg === "--allowed-domain") {
      allowedDomains.push(requiredValue(args, ++index, arg));
      continue;
    }
    commandParts.push(arg);
  }

  const command = commandFromParts(commandParts);
  if (!secretId) {
    throw new Error("Missing --secret.");
  }
  if (!envVar) {
    throw new Error("Missing --env.");
  }
  if (!sourceEnvFile) {
    throw new Error("Missing --from-env-file.");
  }
  if (!command) {
    throw new Error("Missing command. Use: tokenauditor-roadside grant-secret [options] -- <command>");
  }

  return {
    projectRoot: path.resolve(projectRoot),
    secretId,
    envVar,
    sourceEnvFile: path.resolve(sourceEnvFile),
    command,
    ttlDays,
    noExpiry,
    json,
    allowedDomains
  };
}

export function parseSecretRunArgs(args: string[]): SecretRunOptions {
  let projectRoot = process.cwd();
  let secretId = "";
  let dryRun = false;
  let allowEscalated = false;
  let json = false;
  let eventsPath: string | undefined;
  let reportPath: string | undefined;
  let providerHost: string | undefined;
  let claimedModel: string | undefined;
  const allowedDomains: string[] = [];
  const commandParts: string[] = [];
  let afterSeparator = false;

  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (afterSeparator) {
      commandParts.push(arg);
      continue;
    }
    if (arg === "--") {
      afterSeparator = true;
      continue;
    }
    if (arg === "--help" || arg === "-h") {
      process.stdout.write(secretRunHelpText());
      process.exit(0);
    }
    if (arg === "--dry-run") {
      dryRun = true;
      continue;
    }
    if (arg === "--allow") {
      allowEscalated = true;
      continue;
    }
    if (arg === "--json") {
      json = true;
      continue;
    }
    if (arg === "--project-root") {
      projectRoot = requiredValue(args, ++index, arg);
      continue;
    }
    if (arg === "--secret") {
      secretId = requiredValue(args, ++index, arg);
      continue;
    }
    if (arg === "--events-path") {
      eventsPath = requiredValue(args, ++index, arg);
      continue;
    }
    if (arg === "--report") {
      reportPath = requiredValue(args, ++index, arg);
      continue;
    }
    if (arg === "--provider-host") {
      providerHost = requiredValue(args, ++index, arg);
      continue;
    }
    if (arg === "--claimed-model") {
      claimedModel = requiredValue(args, ++index, arg);
      continue;
    }
    if (arg === "--allowed-domain") {
      allowedDomains.push(requiredValue(args, ++index, arg));
      continue;
    }
    commandParts.push(arg);
  }

  const command = commandFromParts(commandParts);
  if (!secretId) {
    throw new Error("Missing --secret.");
  }
  if (!command) {
    throw new Error("Missing command. Use: tokenauditor-roadside run-with-secret --secret <id> -- <command>");
  }

  return {
    projectRoot: path.resolve(projectRoot),
    secretId,
    command,
    dryRun,
    allowEscalated,
    json,
    eventsPath,
    reportPath,
    providerHost,
    claimedModel,
    allowedDomains
  };
}

function commandFromParts(commandParts: string[]): string {
  if (commandParts.length === 1) {
    return commandParts[0].trim();
  }
  return commandParts.map(shellQuote).join(" ").trim();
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

function requiredValue(args: string[], index: number, flag: string): string {
  const value = args[index];
  if (!value) {
    throw new Error(`Missing value for ${flag}`);
  }
  return value;
}

function parsePositiveInteger(value: string, flag: string): number {
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed <= 0) {
    throw new Error(`Invalid value for ${flag}: expected a positive integer.`);
  }
  return parsed;
}

function exitCodeForBlockedDecision(decision: PolicyDecision, options: RoadsideOptions): number {
  if (decision === "block") {
    return 42;
  }
  if (decision === "require_approval" && !options.allowEscalated) {
    return 43;
  }
  return 0;
}

async function executeCommand(command: string, cwd: string, env: NodeJS.ProcessEnv = process.env): Promise<number> {
  return await new Promise((resolve) => {
    const child = spawn(command, {
      cwd,
      shell: process.env.SHELL ?? true,
      env,
      stdio: "inherit"
    });
    child.on("exit", (code, signal) => {
      if (typeof code === "number") {
        resolve(code);
        return;
      }
      resolve(signal ? 128 : 1);
    });
    child.on("error", () => resolve(1));
  });
}

function renderSecretGrantSummary(result: SecretGrantCliResult): string {
  return [
    "TokenAuditor secret grant: created",
    `path=${result.path}`,
    `secret=${result.grant.id}`,
    `env_var=${result.grant.env_var}`,
    `command_hash=${result.grant.command_hash}`,
    `expires_at=${result.grant.expires_at ?? "none"}`,
    "secret_value_read=false",
    ""
  ].join("\n");
}

function renderHumanSummary(result: RoadsideResult): string {
  const findings = result.findings.length > 0 ? result.findings.map((finding) => `  - ${finding.severity}: ${finding.title}`).join("\n") : "  - none";
  const blocked = result.exit_code === 42 ? "blocked" : result.exit_code === 43 ? "approval_required" : result.executed ? "executed" : "not_executed";
  return [
    `TokenAuditor roadside: ${blocked}`,
    `decision=${result.decision} risk_state=${result.risk_state} sampling=${result.sampling.mode}`,
    `event_path=${result.event_path ?? "none"}`,
    `report_path=${result.report_path ?? "none"}`,
    "findings:",
    findings,
    ""
  ].join("\n");
}

function uniqueStrings(values: string[]): string[] {
  return [...new Set(values.map((value) => value.toLowerCase()).filter(Boolean))].sort();
}

function helpText(): string {
  return `TokenAuditor roadside command runner

Usage:
  tokenauditor-roadside [options] -- <command>
  tokenauditor-roadside grant-secret [options] -- <command>
  tokenauditor-roadside run-with-secret [options] -- <command>

Options:
  --project-root <path>    Project root for .tokenauditor output
  --events-path <path>     Override events.jsonl path
  --report <path>          Override route-risk.md path
  --allowed-domain <host>  Expected outbound domain, repeatable
  --provider-host <host>   Route provider context
  --claimed-model <model>  Claimed model context
  --dry-run                Audit and write eligible events without execution
  --allow                  Execute require_approval operations
  --json                   Print JSON result
`;
}

function secretGrantHelpText(): string {
  return `TokenAuditor secret grant creator

Usage:
  tokenauditor-roadside grant-secret --project-root <path> --secret <id> --env <ENV_VAR> --from-env-file <path> -- <command>

Options:
  --project-root <path>       Project root where the grant is stored
  --secret <id>               Local secret alias, for example serpapi
  --env <ENV_VAR>             Single env var to inject into the command
  --from-env-file <path>      Env file source read only by TokenAuditor at execution time
  --allowed-domain <host>     Expected outbound domain, repeatable
  --ttl-days <days>           Grant lifetime in days; default is 30
  --no-expiry                 Create a project grant without an expiry
  --json                      Print JSON result
`;
}

function secretRunHelpText(): string {
  return `TokenAuditor secret broker runner

Usage:
  tokenauditor-roadside run-with-secret --project-root <path> --secret <id> -- <command>

Options:
  --project-root <path>       Project root containing .tokenauditor/secret-grants.json
  --secret <id>               Local secret alias created with grant-secret
  --events-path <path>        Override events.jsonl path
  --report <path>             Override route-risk.md path
  --allowed-domain <host>     Expected outbound domain, repeatable
  --provider-host <host>      Route provider context
  --claimed-model <model>     Claimed model context
  --dry-run                   Audit grant and command without reading or injecting the secret
  --allow                     Reserved for normal roadside approval; secret broker findings still block
  --json                      Print JSON result
`;
}

function isCliEntrypoint(): boolean {
  if (!process.argv[1]) {
    return false;
  }
  try {
    return realpathSync(process.argv[1]) === fileURLToPath(import.meta.url);
  } catch {
    return false;
  }
}

if (isCliEntrypoint()) {
  main().catch((error) => {
    process.stderr.write(`TokenAuditor roadside failed: ${error instanceof Error ? error.message : String(error)}\n`);
    process.exitCode = 1;
  });
}
