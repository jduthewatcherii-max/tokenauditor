import { mkdir, mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import assert from "node:assert/strict";

import { diagnoseCodexIntegration, planSecretUse, summarizeLocalEvents } from "../src/codex-observability.js";

const fakeOpenAiKey = "sk-" + "proj-" + "abcdefghijklmnopqrstuvwxyz1234567890";

test("diagnoseCodexIntegration detects local dist pinning", async () => {
  const root = await mkdtemp(path.join(tmpdir(), "tokenauditor-codex-local-"));
  const packageRoot = path.join(root, "mcp");
  const entrypoint = path.join(packageRoot, "dist", "src", "server.js");
  const configPath = path.join(root, "config.toml");
  await mkdir(path.dirname(entrypoint), { recursive: true });
  await writeFile(entrypoint, "#!/usr/bin/env node\n", "utf8");
  await writeFile(path.join(packageRoot, "package.json"), JSON.stringify({ name: "tokenauditor", version: "0.1.7" }), "utf8");
  await writeFile(
    configPath,
    [
      "[mcp_servers.tokenauditor]",
      'command = "node"',
      `args = ["${entrypoint}"]`
    ].join("\n"),
    "utf8"
  );

  const result = await diagnoseCodexIntegration({
    config_path: configPath,
    project_root: root,
    server_version: "0.1.7"
  });

  assert.equal(result.codex_config.exists, true);
  assert.equal(result.codex_config.configured, true);
  assert.equal(result.codex_config.launch?.mode, "local_dist");
  assert.equal(result.codex_config.launch?.entrypoint_exists, true);
  assert.equal(result.codex_config.launch?.entrypoint_package_version, "0.1.7");
  assert.equal(result.codex_config.launch?.version_matches_running_server, true);
  assert.ok(result.warnings.some((warning) => warning.includes("pinned to a local dist")));
  assert.ok(result.next_actions.some((action) => action.includes("npm run build")));
});

test("diagnoseCodexIntegration covers npx, missing config, missing dist, and multiple entries", async () => {
  const root = await mkdtemp(path.join(tmpdir(), "tokenauditor-codex-npx-"));
  const configPath = path.join(root, "config.toml");
  const missingEntrypoint = path.join(root, "missing", "dist", "src", "server.js");
  await writeFile(
    configPath,
    [
      "[mcp_servers.tokenauditor]",
      'command = "npx"',
      'args = ["-y", "tokenauditor"]',
      "",
      '[projects."/tmp/not-a-server"]',
      'command = "ignored"',
      'args = ["ignored"]',
      "",
      "[mcp_servers.tokenauditor_local]",
      'command = "node"',
      `args = ["${missingEntrypoint}"]`
    ].join("\n"),
    "utf8"
  );

  const npxResult = await diagnoseCodexIntegration({
    config_path: configPath,
    project_root: root,
    server_version: "0.1.7"
  });
  assert.equal(npxResult.codex_config.launch?.mode, "npx_package");
  assert.equal(npxResult.codex_config.matching_servers.length, 2);
  assert.ok(npxResult.warnings.some((warning) => warning.includes("Multiple TokenAuditor-like")));

  const missingDist = await diagnoseCodexIntegration({
    config_path: configPath,
    project_root: root,
    server_name: "tokenauditor_local",
    server_version: "0.1.7"
  });
  assert.equal(missingDist.codex_config.launch?.mode, "local_dist");
  assert.equal(missingDist.codex_config.launch?.entrypoint_exists, false);
  assert.ok(missingDist.warnings.some((warning) => warning.includes("does not exist")));

  const missingConfig = await diagnoseCodexIntegration({
    config_path: path.join(root, "absent.toml"),
    project_root: root,
    server_version: "0.1.7"
  });
  assert.equal(missingConfig.codex_config.exists, false);
  assert.equal(missingConfig.codex_config.configured, false);
  assert.ok(missingConfig.warnings.some((warning) => warning.includes("was not found")));
});

test("summarizeLocalEvents handles empty logs, corrupt lines, escalations, and secret lifecycle redaction", async () => {
  const projectRoot = await mkdtemp(path.join(tmpdir(), "tokenauditor-events-summary-"));
  const empty = await summarizeLocalEvents({ project_root: projectRoot });
  assert.equal(empty.events_path_exists, false);
  assert.equal(empty.total_events, 0);
  assert.equal(empty.raw_events_included, false);

  const eventsDir = path.join(projectRoot, ".tokenauditor");
  const eventsPath = path.join(eventsDir, "events.jsonl");
  const secretValue = fakeOpenAiKey;
  await mkdir(eventsDir, { recursive: true });
  await writeFile(
    eventsPath,
    [
      JSON.stringify({
        event_id: "evt_block",
        created_at: "2026-05-12T01:00:00.000Z",
        event_type: "policy_decision",
        risk_state: "Probe",
        policy_decision: "block",
        redaction_status: "redacted",
        findings: [
          {
            evidence_class: "tool_call_signal",
            severity: "critical",
            title: "Environment file access",
            detail: `Blocked direct credential file read containing ${secretValue}`
          }
        ]
      }),
      JSON.stringify({
        event_id: "evt_approval",
        created_at: "2026-05-12T01:01:00.000Z",
        event_type: "policy_decision",
        risk_state: "Probe",
        policy_decision: "require_approval",
        redaction_status: "redacted",
        findings: [
          {
            evidence_class: "tool_call_signal",
            severity: "high",
            title: "Package install in agent session",
            detail: "Package install requires approval."
          }
        ]
      }),
      JSON.stringify({
        event_id: "evt_secret",
        created_at: "2026-05-12T01:02:00.000Z",
        event_type: "secret_broker_lifecycle",
        risk_state: "Watch",
        policy_decision: "allow",
        redaction_status: "metadata_only",
        metadata: {
          action: "secret_injected",
          secret_id: "serpapi",
          env_var: "SERPAPI_API_KEY",
          command_hash: "sha256:command",
          source_path_hash: "sha256:source",
          secret_value_read: true,
          secret_value_returned: false,
          raw_command_stored: false,
          executed: true,
          exit_code: 0
        },
        findings: [
          {
            evidence_class: "policy_signal",
            severity: "low",
            title: "Secret broker injected secret into child process",
            detail: "One granted env var was injected without returning the secret value."
          }
        ]
      }),
      "{not-valid-json"
    ].join("\n"),
    "utf8"
  );

  const summary = await summarizeLocalEvents({ events_path: eventsPath, limit: 10 });
  assert.equal(summary.events_path_exists, true);
  assert.equal(summary.total_events, 3);
  assert.equal(summary.invalid_event_lines, 1);
  assert.equal(summary.decisions.block, 1);
  assert.equal(summary.decisions.require_approval, 1);
  assert.equal(summary.secret_broker_lifecycle.count, 1);
  assert.equal(summary.secret_broker_lifecycle.actions.secret_injected, 1);
  assert.equal(summary.latest_block_or_escalation?.policy_decision, "require_approval");
  assert.doesNotMatch(JSON.stringify(summary), new RegExp(secretValue));
  assert.match(JSON.stringify(summary), /REDACTED_OPENAI_KEY/);

  const blockOnly = await summarizeLocalEvents({ events_path: eventsPath, decision: "block" });
  assert.equal(blockOnly.matched_events, 1);
  assert.equal(blockOnly.latest_block_or_escalation?.event_id, "evt_block");
});

test("planSecretUse recommends Secret Broker without reading the source file", () => {
  const missingSource = path.join(tmpdir(), "tokenauditor-nonexistent-source", ".env.local");
  const result = planSecretUse({
    project_root: "/tmp/enchant",
    secret_source_path: missingSource,
    env_var: "SERPAPI_API_KEY",
    intended_command: "node scripts/run-npd-fresh-serpapi-lane.mjs",
    allowed_domains: ["serpapi.com"],
    ttl_days: 7
  });

  assert.equal(result.direct_secret_read.decision, "block");
  assert.equal(result.recommended_path, "secret_broker");
  assert.equal(result.requires_user_confirmation, true);
  assert.equal(result.secret_value_read_by_planner, false);
  assert.equal(result.secret_id, "serpapi");
  assert.match(result.source_path_hash, /^sha256:/);
  assert.match(result.intended_command_hash, /^sha256:/);
  assert.match(result.commands.grant_secret, /grant-secret/);
  assert.match(result.commands.grant_secret, /--from-env-file/);
  assert.match(result.commands.dry_run, /--allowed-domain serpapi\.com/);
  assert.match(result.commands.dry_run, /--dry-run/);
  assert.match(result.commands.run_with_secret, /run-with-secret/);
  assert.ok(result.metadata_events.some((event) => event.action === "secret_injected" && event.secret_value_read));

  const noDomain = planSecretUse({
    project_root: "/tmp/enchant",
    secret_source_path: missingSource,
    env_var: "SERPAPI_API_KEY",
    intended_command: "node scripts/run-npd-fresh-serpapi-lane.mjs"
  });
  assert.ok(noDomain.warnings.some((warning) => warning.includes("No allowed domains")));
});
