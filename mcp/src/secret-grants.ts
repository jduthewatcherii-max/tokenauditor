import { createHash } from "node:crypto";
import { mkdir, readFile, rename, stat, writeFile } from "node:fs/promises";
import path from "node:path";

export interface SecretGrantSource {
  type: "env_file";
  path: string;
}

export interface SecretGrant {
  id: string;
  env_var: string;
  source: SecretGrantSource;
  project_root: string;
  command_hash: string;
  allowed_domains: string[];
  created_at: string;
  expires_at?: string;
}

export interface SecretGrantStore {
  version: 1;
  grants: SecretGrant[];
}

export interface UpsertSecretGrantInput {
  projectRoot: string;
  secretId: string;
  envVar: string;
  sourceEnvFile: string;
  command: string;
  allowedDomains?: string[];
  ttlDays?: number;
  noExpiry?: boolean;
  now?: Date;
}

export interface SecretGrantMetadata {
  id: string;
  env_var: string;
  command_hash: string;
  allowed_domains: string[];
  created_at: string;
  expires_at?: string;
}

export interface UpsertSecretGrantResult {
  path: string;
  grant: SecretGrantMetadata;
}

export interface LoadSecretGrantInput {
  projectRoot: string;
  secretId: string;
  command: string;
  now?: Date;
}

export function secretGrantsPath(projectRoot: string): string {
  return path.resolve(projectRoot, ".tokenauditor", "secret-grants.json");
}

export function hashSecretGrantCommand(command: string): string {
  return `sha256:${createHash("sha256").update(command).digest("hex")}`;
}

export async function upsertSecretGrant(input: UpsertSecretGrantInput): Promise<UpsertSecretGrantResult> {
  const projectRoot = path.resolve(input.projectRoot);
  const sourceEnvFile = path.resolve(input.sourceEnvFile);
  assertSecretId(input.secretId);
  assertEnvVar(input.envVar);
  assertTtl(input);
  await assertReadableFile(sourceEnvFile);

  const storePath = secretGrantsPath(projectRoot);
  const store = await readSecretGrantStore(projectRoot);
  const now = input.now ?? new Date();
  const grant: SecretGrant = {
    id: input.secretId,
    env_var: input.envVar,
    source: {
      type: "env_file",
      path: sourceEnvFile
    },
    project_root: projectRoot,
    command_hash: hashSecretGrantCommand(input.command),
    allowed_domains: uniqueSorted(input.allowedDomains ?? []),
    created_at: now.toISOString(),
    expires_at: input.noExpiry ? undefined : expiresAt(now, input.ttlDays ?? 30)
  };

  const grants = [...store.grants.filter((item) => item.id !== grant.id), grant].sort((left, right) =>
    left.id.localeCompare(right.id)
  );
  await writeSecretGrantStore(storePath, { version: 1, grants });

  return {
    path: storePath,
    grant: publicSecretGrant(grant)
  };
}

export async function loadSecretGrantForCommand(input: LoadSecretGrantInput): Promise<SecretGrant> {
  const projectRoot = path.resolve(input.projectRoot);
  const store = await readSecretGrantStore(projectRoot);
  const grant = store.grants.find((item) => item.id === input.secretId);
  if (!grant) {
    throw new Error(`No secret grant found for "${input.secretId}". Run tokenauditor-roadside grant-secret first.`);
  }
  if (path.resolve(grant.project_root) !== projectRoot) {
    throw new Error(`Secret grant "${input.secretId}" belongs to a different project root.`);
  }
  if (grant.expires_at && Date.parse(grant.expires_at) <= (input.now ?? new Date()).getTime()) {
    throw new Error(`Secret grant "${input.secretId}" has expired. Re-run grant-secret to renew it.`);
  }
  const commandHash = hashSecretGrantCommand(input.command);
  if (grant.command_hash !== commandHash) {
    throw new Error(`Secret grant "${input.secretId}" does not cover this command. Re-run grant-secret for the exact command.`);
  }
  return grant;
}

export async function loadSecretEnvironment(grant: SecretGrant): Promise<NodeJS.ProcessEnv> {
  if (grant.source.type !== "env_file") {
    throw new Error(`Unsupported secret source for "${grant.id}".`);
  }
  const value = await readEnvFileVariable(grant.source.path, grant.env_var);
  return {
    [grant.env_var]: value
  };
}

export async function readSecretGrantStore(projectRoot: string): Promise<SecretGrantStore> {
  const storePath = secretGrantsPath(projectRoot);
  try {
    const raw = await readFile(storePath, "utf8");
    return parseSecretGrantStore(raw, storePath);
  } catch (error) {
    if (isNodeError(error) && error.code === "ENOENT") {
      return { version: 1, grants: [] };
    }
    throw error;
  }
}

export function publicSecretGrant(grant: SecretGrant): SecretGrantMetadata {
  return {
    id: grant.id,
    env_var: grant.env_var,
    command_hash: grant.command_hash,
    allowed_domains: grant.allowed_domains,
    created_at: grant.created_at,
    expires_at: grant.expires_at
  };
}

async function writeSecretGrantStore(storePath: string, store: SecretGrantStore): Promise<void> {
  await mkdir(path.dirname(storePath), { recursive: true });
  const temporaryPath = `${storePath}.${process.pid}.${Date.now()}.tmp`;
  await writeFile(temporaryPath, `${JSON.stringify(store, null, 2)}\n`, { encoding: "utf8", mode: 0o600 });
  await rename(temporaryPath, storePath);
}

function parseSecretGrantStore(raw: string, storePath: string): SecretGrantStore {
  const parsed = JSON.parse(raw) as Partial<SecretGrantStore>;
  if (parsed.version !== 1 || !Array.isArray(parsed.grants)) {
    throw new Error(`Invalid secret grant store at ${storePath}.`);
  }
  return {
    version: 1,
    grants: parsed.grants.map((grant) => parseSecretGrant(grant, storePath))
  };
}

function parseSecretGrant(value: unknown, storePath: string): SecretGrant {
  if (!value || typeof value !== "object") {
    throw new Error(`Invalid secret grant entry at ${storePath}.`);
  }
  const candidate = value as Partial<SecretGrant>;
  if (
    typeof candidate.id !== "string" ||
    typeof candidate.env_var !== "string" ||
    typeof candidate.project_root !== "string" ||
    typeof candidate.command_hash !== "string" ||
    typeof candidate.created_at !== "string" ||
    !Array.isArray(candidate.allowed_domains) ||
    !candidate.source ||
    candidate.source.type !== "env_file" ||
    typeof candidate.source.path !== "string"
  ) {
    throw new Error(`Invalid secret grant entry at ${storePath}.`);
  }
  return {
    id: candidate.id,
    env_var: candidate.env_var,
    source: {
      type: "env_file",
      path: candidate.source.path
    },
    project_root: candidate.project_root,
    command_hash: candidate.command_hash,
    allowed_domains: candidate.allowed_domains.filter((item): item is string => typeof item === "string"),
    created_at: candidate.created_at,
    expires_at: typeof candidate.expires_at === "string" ? candidate.expires_at : undefined
  };
}

async function readEnvFileVariable(filePath: string, envVar: string): Promise<string> {
  assertEnvVar(envVar);
  const raw = await readFile(filePath, "utf8");
  for (const line of raw.split(/\r?\n/)) {
    const parsed = parseEnvLine(line);
    if (parsed?.key === envVar) {
      return parsed.value;
    }
  }
  throw new Error(`Secret environment variable "${envVar}" was not found in the configured env file.`);
}

function parseEnvLine(line: string): { key: string; value: string } | undefined {
  const trimmed = line.trim();
  if (!trimmed || trimmed.startsWith("#")) {
    return undefined;
  }
  const match = /^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/.exec(trimmed);
  if (!match) {
    return undefined;
  }
  const [, key, rawValue] = match;
  return {
    key,
    value: parseEnvValue(rawValue)
  };
}

function parseEnvValue(rawValue: string): string {
  const value = rawValue.trim();
  if (value.startsWith("'")) {
    const end = value.lastIndexOf("'");
    return end > 0 ? value.slice(1, end) : value.slice(1);
  }
  if (value.startsWith('"')) {
    const end = value.lastIndexOf('"');
    const inner = end > 0 ? value.slice(1, end) : value.slice(1);
    return inner
      .replaceAll("\\n", "\n")
      .replaceAll("\\r", "\r")
      .replaceAll("\\t", "\t")
      .replaceAll('\\"', '"')
      .replaceAll("\\\\", "\\");
  }
  return stripInlineComment(value).trim();
}

function stripInlineComment(value: string): string {
  for (let index = 0; index < value.length; index += 1) {
    if (value[index] === "#" && (index === 0 || /\s/.test(value[index - 1] ?? ""))) {
      return value.slice(0, index);
    }
  }
  return value;
}

function expiresAt(now: Date, ttlDays: number): string {
  return new Date(now.getTime() + ttlDays * 24 * 60 * 60 * 1000).toISOString();
}

async function assertReadableFile(filePath: string): Promise<void> {
  const stats = await stat(filePath);
  if (!stats.isFile()) {
    throw new Error(`Secret source is not a file: ${filePath}`);
  }
}

function assertSecretId(secretId: string): void {
  if (!/^[A-Za-z0-9._-]+$/.test(secretId)) {
    throw new Error("Secret id must use only letters, numbers, dot, underscore, or dash.");
  }
}

function assertEnvVar(envVar: string): void {
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(envVar)) {
    throw new Error("Secret env var must be a valid environment variable name.");
  }
}

function assertTtl(input: Pick<UpsertSecretGrantInput, "ttlDays" | "noExpiry">): void {
  if (input.noExpiry && input.ttlDays !== undefined) {
    throw new Error("Use either --ttl-days or --no-expiry, not both.");
  }
  if (input.ttlDays !== undefined && (!Number.isInteger(input.ttlDays) || input.ttlDays <= 0)) {
    throw new Error("Secret grant TTL must be a positive integer day count.");
  }
}

function uniqueSorted(values: string[]): string[] {
  return [...new Set(values.map((value) => value.toLowerCase()).filter(Boolean))].sort();
}

function isNodeError(error: unknown): error is NodeJS.ErrnoException {
  return Boolean(error && typeof error === "object" && "code" in error);
}
