# tokenauditor MCP release notes

## v0.1.7

Release date: 2026-05-16

### Added

- Added the public Aggregator Integrity Playbook for API aggregator model
  substitution, identity drift, degradation, fallback, and route-mediated
  tool-call evidence reviews.

### Changed

- Updated npm metadata to point at the clean public trust repo:
  `https://github.com/jduthewatcherii-max/tokenauditor`.

### Safety Notes

- v0.1.7 does not add active probe execution. Probe remains a plan-only path
  until the operator approves target, sample size, cost, and data boundary.

## v0.1.6

Release date: 2026-05-12

### Added

- Added `diagnose_codex_integration` so Codex can explain whether TokenAuditor
  is configured, whether it is launched through `npx` or a local pinned
  `dist/src/server.js`, and whether local evidence paths exist.
- Added `summarize_local_events` for redacted summaries of local
  `.tokenauditor/events.jsonl` decisions, recent blocks, approval gates, and
  Secret Broker lifecycle events.
- Added `plan_secret_use` to produce a Secret Broker grant/run path for
  authorized secret use without reading the source credential file.

### Safety Notes

- v0.1.6 does not auto-update Codex config, does not rewrite MCP setup, and
  does not add a global Codex tool-call hook.
- The new Codex observability tools are read-only/planning-only and do not
  return raw event lines or secret values.

## v0.1.5

Release date: 2026-05-11

### Added

- Added metadata-only `secret_broker_lifecycle` events for secret grant
  creation, dry-run checks, blocked-before-read decisions, and successful
  inject-only execution.
- Added a `Secret Broker Lifecycle` section to the local route-risk report so
  secret broker usage can be reviewed without reading raw commands or secrets.

## v0.1.4

Release date: 2026-05-09

### Added

- Added `tokenauditor-roadside grant-secret` for project-scoped secret broker
  grants. Grants bind one local alias to one env var, one source env file, one
  exact command hash, allowed domains, and an optional expiry.
- Added `tokenauditor-roadside run-with-secret` for inject-only execution. The
  runner reads only the granted env var at execution time, injects it into the
  child process, and does not return or log the secret value.
- Added regression coverage for secret grant creation, inject-only execution,
  dry-run behavior that does not read the env file, and command mismatch
  handling that fails before secret access.
- Added package-publish screening so `npm publish` / `pnpm publish` /
  `yarn publish` require explicit approval in roadside sessions.
- Fixed the `tokenauditor-roadside` npm bin entrypoint when launched through
  npm's `.bin` symlink.

### Safety Notes

- Secret grants are stored under `.tokenauditor/secret-grants.json`; the file
  contains metadata and source paths, not secret values.
- Secret broker execution is stricter than normal roadside execution: direct
  shell references to the granted env var, env dumps, package mutation, uploads,
  unknown outbound domains, or any other roadside finding block before the
  secret is read.

## v0.1.3

Release date: 2026-05-09

This version was published and immediately superseded by v0.1.4 after
post-publish smoke testing found that the `tokenauditor-roadside` npm bin did
not execute correctly through npm's `.bin` symlink.

## v0.1.2

Release date: 2026-05-07

This patch release fixes the roadside runner's approved `.env*` handoff path
while keeping outbound credential movement blocked.

## Install

```bash
npx -y tokenauditor
```

The package exposes `tokenauditor`, `tokenauditor-mcp`, and
`tokenauditor-roadside` bin aliases.

## Fixed In v0.1.2

- Local `.env*` handoffs now require explicit approval instead of being
  hard-blocked. This supports commands such as loading a local API key into the
  environment for one approved script run.
- `.env*` access combined with upload, outbound copy, DNS exfiltration, or
  inline network exfiltration still hard-blocks.
- SSH, AWS, gcloud ADC, npmrc, and pypirc credential-file access remains
  hard-blocked.
- `tokenauditor-roadside -- zsh -lc '...'` now preserves the quoted shell
  payload instead of flattening arguments into an unsafe command string.

## What Is Included

- MCP stdio server with fourteen tools:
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
- One-command local demo through `npm run demo`.
- Codex, Claude Desktop, and Cursor setup snippets.
- Local report generation for `TokenAuditor Route Risk Memo`.
- Local transparency events with redaction before write.
- Roadside sampling policy:
  - 1% deterministic baseline deep-audit sample for low-risk events.
  - 5% maximum deep-audit ceiling for non-suspicious events.
  - suspicious events bypass baseline sampling.
  - active probes require explicit user consent.
- Model substitution evaluator for API aggregator route evidence.
- Degradation-window evaluator for model quality and capability drift.

## Threat Coverage

The test suite includes local-only simulations for:

- `Your Agent Is Mine`-style malicious intermediary paths:
  - response-side payload injection
  - dependency-targeted injection
  - conditional delivery
  - passive secret exfiltration
  - leaked-key poisoning
  - weak-relay chain poisoning
- Additional MCP and agent supply-chain variants:
  - startup command compromise
  - sensitive token disclosure
  - exfiltration channels
  - tool metadata poisoning
  - SSRF and internal target access
  - route trace drift
- Core detector variants for redaction, route discovery, trace audit,
  tool-call screening, model identity, degradation windows, policy gates, and
  sampling-policy guardrails.

## Verification Snapshot

Before this package was published:

- `npm test` passed with 51 tests.
- `npm run smoke` passed through the MCP SDK.
- `npm audit --audit-level=moderate` reported 0 vulnerabilities.
- `npm publish --dry-run` passed.
- Public registry smoke passed after publish: `npx -y tokenauditor@0.1.2`
  launched the MCP server, listed eleven tools, and verified
  `roadside_screen_tool_call` blocks a `curl | bash` fixture without execution.

## Limits

- This release is a local evidence evaluator, not a production proxy.
- It does not prove any supplier is malicious from a single anomaly.
- It does not run live probes by default.
- It does not collect raw prompts, raw responses, API keys, session tokens,
  private keys, or passwords.
- The next highest-value validation step is real redacted provider/router trace
  fixtures for false-positive and false-negative calibration.

## Local Development

For source-based development:

```bash
cd /path/to/tokenauditor/mcp
npm install
npm run build
npm run demo
```
