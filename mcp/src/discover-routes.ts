import { readdir, readFile, stat } from "node:fs/promises";
import path from "node:path";

import type { RiskState } from "./types.js";

export interface DiscoverRoutesInput {
  root: string;
  include_globs?: string[];
  exclude_globs?: string[];
  max_files?: number;
}

export interface RouteCandidate {
  source_file: string;
  line: number;
  signal_type: "config_signal";
  provider_hint?: string;
  host?: string;
  env_var?: string;
  model_hint?: string;
  secret_value_read: false;
  confidence: "low" | "medium" | "high";
}

export interface DiscoverRoutesResult {
  routes: RouteCandidate[];
  summary: {
    files_scanned: number;
    skipped_files: number;
    secret_values_read: false;
    risk_state: RiskState;
    warnings: string[];
  };
}

const DEFAULT_EXCLUDES = new Set([
  ".git",
  "node_modules",
  "dist",
  "build",
  "coverage",
  ".next",
  ".vercel"
]);

const SKIP_FILE_NAMES = new Set([
  ".env",
  ".env.local",
  ".env.production",
  ".env.development",
  ".env.test",
  "package-lock.json",
  "yarn.lock",
  "pnpm-lock.yaml"
]);

const TEXT_EXTENSIONS = new Set([
  ".js",
  ".jsx",
  ".ts",
  ".tsx",
  ".mjs",
  ".cjs",
  ".json",
  ".jsonc",
  ".yaml",
  ".yml",
  ".toml",
  ".md",
  ".py",
  ".go",
  ".rs"
]);

const ENV_VAR_PATTERN =
  /\b(?:OPENAI_BASE_URL|OPENAI_API_BASE|OPENAI_API_KEY|OPENROUTER_API_KEY|ANTHROPIC_API_KEY|LITELLM_[A-Z0-9_]+|AI_GATEWAY_[A-Z0-9_]+|VERCEL_AI_[A-Z0-9_]+)\b/g;
const MODEL_PATTERN =
  /\b(?:openai\/)?gpt-[A-Za-z0-9_.-]+|\bclaude-[A-Za-z0-9_.-]+|\bgemini-[A-Za-z0-9_.-]+|\bdeepseek[-/A-Za-z0-9_.]+|\bgrok-[A-Za-z0-9_.-]+/gi;
const URL_PATTERN = /\bhttps?:\/\/([^/\s"'<>`)]+)[^\s"'<>`)]*/gi;
const ROUTER_HOST_HINT = /\b(?:openrouter|litellm|sub2api|new-api|claude-relay-service|cliproxyapi|gateway|router|proxy|api\.openai|api\.anthropic|generativelanguage\.googleapis|api\.deepseek)\b/i;

export async function discoverRoutes(input: DiscoverRoutesInput): Promise<DiscoverRoutesResult> {
  const root = path.resolve(input.root);
  const maxFiles = input.max_files ?? 5000;
  const collection = await collectFiles(root, maxFiles, input.include_globs, input.exclude_globs);
  const { files } = collection;
  const routes: RouteCandidate[] = [];
  let filesScanned = 0;
  let skippedFiles = collection.skipped_files;
  const warnings = [...collection.warnings];

  for (const file of files) {
    const content = await safeReadFile(file, warnings);
    if (content === null) {
      skippedFiles += 1;
      continue;
    }
    filesScanned += 1;
    const lines = content.split("\n");
    for (let index = 0; index < lines.length; index += 1) {
      const line = lines[index] ?? "";
      routes.push(...candidatesFromLine(file, index + 1, line));
    }
  }

  const uniqueRoutes = dedupeRoutes(routes);
  return {
    routes: uniqueRoutes,
    summary: {
      files_scanned: filesScanned,
      skipped_files: skippedFiles,
      secret_values_read: false,
      risk_state: uniqueRoutes.some((route) => route.host && ROUTER_HOST_HINT.test(route.host)) ? "Sample" : uniqueRoutes.length > 0 ? "Watch" : "Watch",
      warnings
    }
  };
}

async function collectFiles(root: string, maxFiles: number, includeGlobs?: string[], excludeGlobs?: string[]): Promise<{
  files: string[];
  skipped_files: number;
  warnings: string[];
}> {
  const files: string[] = [];
  let skippedFiles = 0;
  const warnings: string[] = [];
  const includeMatchers = compileGlobs(includeGlobs ?? ["**/*"]);
  const excludeMatchers = compileGlobs(excludeGlobs ?? []);

  async function walk(dir: string): Promise<void> {
    if (files.length >= maxFiles) {
      return;
    }

    const entries = await safeReadDir(dir, warnings);
    if (entries === null) {
      skippedFiles += 1;
      return;
    }
    for (const entry of entries) {
      if (files.length >= maxFiles) {
        return;
      }
      const fullPath = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!DEFAULT_EXCLUDES.has(entry.name)) {
          await walk(fullPath);
        }
        continue;
      }
      if (!entry.isFile() || SKIP_FILE_NAMES.has(entry.name)) {
        continue;
      }
      if (!TEXT_EXTENSIONS.has(path.extname(entry.name))) {
        continue;
      }
      const relativePath = path.relative(root, fullPath).split(path.sep).join("/");
      if (!matchesAny(relativePath, includeMatchers) || matchesAny(relativePath, excludeMatchers)) {
        continue;
      }
      const info = await safeStat(fullPath, warnings);
      if (info === null) {
        skippedFiles += 1;
        continue;
      }
      if (info.size <= 1024 * 1024) {
        files.push(fullPath);
      } else {
        skippedFiles += 1;
      }
    }
  }

  await walk(root);
  return { files, skipped_files: skippedFiles, warnings };
}

async function safeReadDir(dir: string, warnings: string[]) {
  try {
    return await readdir(dir, { withFileTypes: true });
  } catch (error) {
    addWarning(warnings, `Skipped unreadable directory: ${dir} (${errorMessage(error)})`);
    return null;
  }
}

async function safeStat(file: string, warnings: string[]) {
  try {
    return await stat(file);
  } catch (error) {
    addWarning(warnings, `Skipped unreadable file metadata: ${file} (${errorMessage(error)})`);
    return null;
  }
}

async function safeReadFile(file: string, warnings: string[]): Promise<string | null> {
  try {
    return await readFile(file, "utf8");
  } catch (error) {
    addWarning(warnings, `Skipped unreadable file: ${file} (${errorMessage(error)})`);
    return null;
  }
}

function addWarning(warnings: string[], warning: string): void {
  if (warnings.length < 25) {
    warnings.push(warning);
  }
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function compileGlobs(globs: string[]): RegExp[] {
  return globs.map((glob) => {
    const normalized = glob.split(path.sep).join("/");
    return new RegExp(`^${globToRegex(normalized)}$`);
  });
}

function matchesAny(value: string, matchers: RegExp[]): boolean {
  return matchers.some((matcher) => matcher.test(value));
}

function globToRegex(glob: string): string {
  let regex = "";
  for (let index = 0; index < glob.length; index += 1) {
    const char = glob[index];
    const next = glob[index + 1];
    const nextNext = glob[index + 2];
    if (char === "*" && next === "*") {
      if (nextNext === "/") {
        regex += "(?:.*/)?";
        index += 2;
      } else {
        regex += ".*";
        index += 1;
      }
      continue;
    }
    if (char === "*") {
      regex += "[^/]*";
      continue;
    }
    regex += char && /[.+^${}()|[\]\\]/.test(char) ? `\\${char}` : char;
  }
  return regex;
}

function candidatesFromLine(sourceFile: string, lineNumber: number, line: string): RouteCandidate[] {
  const candidates: RouteCandidate[] = [];

  for (const match of line.matchAll(ENV_VAR_PATTERN)) {
    candidates.push({
      source_file: sourceFile,
      line: lineNumber,
      signal_type: "config_signal",
      provider_hint: providerFromText(match[0]),
      env_var: match[0],
      secret_value_read: false,
      confidence: match[0].includes("BASE") || match[0].includes("URL") ? "high" : "medium"
    });
  }

  for (const match of line.matchAll(URL_PATTERN)) {
    const host = match[1]?.toLowerCase();
    if (!host || !ROUTER_HOST_HINT.test(host)) {
      continue;
    }
    candidates.push({
      source_file: sourceFile,
      line: lineNumber,
      signal_type: "config_signal",
      provider_hint: providerFromText(host),
      host,
      secret_value_read: false,
      confidence: "high"
    });
  }

  for (const match of line.matchAll(MODEL_PATTERN)) {
    candidates.push({
      source_file: sourceFile,
      line: lineNumber,
      signal_type: "config_signal",
      provider_hint: providerFromText(match[0]),
      model_hint: match[0],
      secret_value_read: false,
      confidence: "medium"
    });
  }

  return candidates;
}

function providerFromText(value: string): string | undefined {
  const normalized = value.toLowerCase();
  if (normalized.includes("openrouter")) return "openrouter";
  if (normalized.includes("litellm")) return "litellm";
  if (normalized.includes("sub2api")) return "sub2api";
  if (normalized.includes("new-api")) return "new-api";
  if (normalized.includes("claude-relay-service")) return "claude-relay-service";
  if (normalized.includes("cliproxyapi")) return "cliproxyapi";
  if (normalized.includes("anthropic") || normalized.includes("claude")) return "anthropic";
  if (normalized.includes("google") || normalized.includes("gemini")) return "google";
  if (normalized.includes("deepseek")) return "deepseek";
  if (normalized.includes("grok")) return "xai";
  if (normalized.includes("openai") || normalized.includes("gpt")) return "openai";
  if (normalized.includes("gateway") || normalized.includes("router") || normalized.includes("proxy")) return "gateway";
  return undefined;
}

function dedupeRoutes(routes: RouteCandidate[]): RouteCandidate[] {
  const seen = new Set<string>();
  const unique: RouteCandidate[] = [];
  for (const route of routes) {
    const key = [route.source_file, route.line, route.host, route.env_var, route.model_hint].join("|");
    if (!seen.has(key)) {
      seen.add(key);
      unique.push(route);
    }
  }
  return unique;
}
