import { createHash } from "node:crypto";
import { appendFile, mkdir } from "node:fs/promises";
import path from "node:path";

import { redactSecrets } from "./redaction.js";
import type { TransparencyEvent } from "./types.js";

export interface AppendEventInput {
  project_root?: string;
  events_path?: string;
  event: TransparencyEvent;
}

export interface AppendEventResult {
  written: boolean;
  event_id: string;
  path: string;
}

export async function appendTransparencyEvent(input: AppendEventInput): Promise<AppendEventResult> {
  const eventPath = resolveEventsPath(input);
  const now = new Date();
  const eventId = createEventId(now, input.event);
  const safeEvent = redactJsonValue(input.event) as TransparencyEvent;
  const record = {
    event_id: eventId,
    created_at: now.toISOString(),
    ...safeEvent,
    redaction_status: safeEvent.redaction_status ?? "redacted"
  };

  await mkdir(path.dirname(eventPath), { recursive: true });
  await appendFile(eventPath, `${JSON.stringify(record)}\n`, "utf8");

  return {
    written: true,
    event_id: eventId,
    path: eventPath
  };
}

export function defaultEventsPath(projectRoot = process.cwd()): string {
  return path.resolve(projectRoot, ".tokenauditor", "events.jsonl");
}

function resolveEventsPath(input: AppendEventInput): string {
  if (input.events_path) {
    return path.resolve(input.events_path);
  }
  return defaultEventsPath(input.project_root);
}

function redactJsonValue(value: unknown): unknown {
  if (typeof value === "string") {
    return redactSecrets(value).text;
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactJsonValue(item));
  }
  if (value && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value).map(([key, nestedValue]) => [key, redactJsonValue(nestedValue)])
    );
  }
  return value;
}

function createEventId(now: Date, event: TransparencyEvent): string {
  const day = now.toISOString().slice(0, 10).replace(/-/g, "");
  const digest = createHash("sha256")
    .update(`${now.toISOString()}:${JSON.stringify(event)}`)
    .digest("hex")
    .slice(0, 10);
  return `evt_${day}_${digest}`;
}
