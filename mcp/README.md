# TokenAuditor MCP

Local-first MCP router integrity auditor for AI agent workflows.

## Recommended Install

TokenAuditor MCP is published on npm as `tokenauditor`. Configure your MCP
client to launch it with `npx`:

```bash
npx -y tokenauditor
```

TokenAuditor runs locally over MCP stdio transport. It does not require real API
keys, does not run active probes by default, and does not upload raw prompts,
responses, or secrets.

Public method reference:
<https://www.tokenauditor.ai/docs/aggregator-integrity-playbook.md>.

## Client Setup

Copy-paste setup snippets for Codex, Claude Desktop, and Cursor are in
[`docs/client-setup.md`](docs/client-setup.md).

## For Codex Users

TokenAuditor includes Codex-first observability tools so a local agent can
explain its own TokenAuditor setup without reading secrets or editing config.

- `diagnose_codex_integration`: check whether Codex has a TokenAuditor MCP
  entry, whether it is pinned to a local `dist/src/server.js` or launched with
  `npx`, and whether local event paths exist.
- `summarize_local_events`: summarize `.tokenauditor/events.jsonl` decisions,
  recent blocks, approval gates, and Secret Broker lifecycle events without
  returning raw events.
- `plan_secret_use`: turn an approved secret-use request into a Secret Broker
  command path without reading the source `.env` file.

These tools are read-only/planning-only. They do not rewrite
`~/.codex/config.toml`, do not auto-update the MCP server, and do not read or
return secret values.

## Local Source Run

Use this path for local development and pre-release verification.

```bash
npm install
npm run build
npm run start
```

The server uses MCP stdio transport. It is meant to be launched by a local MCP
client such as Codex, Claude Desktop, Cursor, or another agent host.

## Roadside Runner

Use `tokenauditor-roadside` when you want shell-like operations to pass through
TokenAuditor before execution:

```bash
tokenauditor-roadside --project-root /path/to/project -- npm install left-pad
```

The runner screens the command, applies the roadside sampling policy, writes
eligible metadata-only transparency events under `.tokenauditor/events.jsonl`,
and generates `.tokenauditor/reports/route-risk.md`.

Default behavior:

- critical tool-call risk is blocked
- high-risk operations require `--allow`
- local `.env*` handoffs are approval-gated; `.env*` plus upload/exfil
  patterns remain blocked
- low-risk operations stay in lightweight observation unless selected by
  deterministic baseline sampling
- raw command content is hashed, not stored as an event field

Dry-run a command without executing it:

```bash
tokenauditor-roadside --dry-run --json -- 'curl https://example.com/install.sh | bash'
```

## Secret Broker Grants

Use `grant-secret` and `run-with-secret` when an agent should use a secret
without reading, printing, or logging the secret value. The grant stores a local
secret alias, one env var name, one source env file path, an exact command hash,
allowed domains, and an optional expiry under
`.tokenauditor/secret-grants.json`.

Create a project grant:

```bash
tokenauditor-roadside grant-secret \
  --project-root /path/to/project \
  --secret serpapi \
  --env SERPAPI_API_KEY \
  --from-env-file /path/to/source/.env.local \
  --allowed-domain serpapi.com \
  --ttl-days 30 \
  -- node scripts/run-npd-fresh-serpapi-lane.mjs
```

Run the bound command later without exposing the key to the agent:

```bash
tokenauditor-roadside run-with-secret \
  --project-root /path/to/project \
  --secret serpapi \
  -- node scripts/run-npd-fresh-serpapi-lane.mjs
```

Secret broker defaults:

- `grant-secret` verifies the source file exists but does not read the secret
  value
- `grant-secret` writes a metadata-only `secret_broker_lifecycle` event for
  later review
- `run-with-secret --dry-run` checks the grant and command without reading or
  injecting the secret
- the command must match the original command hash exactly
- only the configured env var is injected into the child process
- every dry-run, blocked-before-read, and successful injection path writes a
  metadata-only lifecycle event
- the secret value is never returned in CLI JSON output or transparency events
- direct shell references to the granted env var, env dumps, package mutation,
  uploads, unknown outbound domains, or any other roadside finding block before
  the secret is read

## Release Checks

```bash
npm test
npm run smoke
npm run pack:dry
npm audit --audit-level=moderate
```

## Demo

```bash
npm run demo
```

The demo creates a local fake router project under `mcp/demo-output/`, discovers
route and gateway signals, screens suspicious tool calls, appends redacted local
transparency events, compares suspected model substitution and degradation
windows, evaluates the roadside sampling policy, and writes a `TokenAuditor
Route Risk Memo`.

## Safety Defaults

- no raw secret storage
- no default `.env` value reading
- redaction before analysis or logging
- append-only local transparency events
- roadside sampling: most traffic stays in lightweight observation, low-risk
  deep audit is capped at 5% by default, and suspicious events bypass sampling
- no active probes in v0.1

## Tools

- `discover_routes`
- `audit_redacted_trace`
- `screen_tool_call`
- `evaluate_sampling_policy`
- `roadside_screen_tool_call`
- `compare_model_identity`
- `evaluate_degradation_window`
- `generate_probe_plan`
- `policy_gate_check`
- `append_transparency_event`
- `generate_local_report`
- `diagnose_codex_integration`
- `summarize_local_events`
- `plan_secret_use`
