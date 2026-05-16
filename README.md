# TokenAuditor.ai

TokenAuditor.ai is a local-first evidence layer for AI router and gateway
integrity. It helps inspect model-route claims, fallback disclosure, model
identity drift, degradation windows, and risky agent tool calls without asking
users to upload raw prompts, logs, or secrets.

Install the MCP server:

```bash
npx -y tokenauditor
```

MCP client config:

```toml
[mcp_servers.tokenauditor]
command = "npx"
args = ["-y", "tokenauditor"]
```

The npm package is public as `tokenauditor@0.1.7`. The v0 execution path is a
local stdio MCP server, not a website upload flow.

Links:

- Website: <https://tokenauditor.ai>
- Public repo: <https://github.com/jduthewatcherii-max/tokenauditor>
- Aggregator Integrity Playbook: `docs/aggregator-integrity-playbook.md`
- npm: <https://www.npmjs.com/package/tokenauditor>
- MCP setup: `mcp/docs/client-setup.md`
- Security policy: `SECURITY.md`

## Why It Exists

AI infrastructure buyers increasingly depend on systems they cannot directly
verify:

- "This route uses the full model."
- "Our gateway never swaps models."
- "Fallback is always disclosed."
- "Our API is cheaper without quality loss."
- "Our agent tool calls are safe."
- "This endpoint has not been silently degraded."

TokenAuditor.ai exists because the AI supply chain needs a neutral evidence
layer, not another self-reported benchmark.

The first wedge is intentionally narrow:

> MCP-based router and gateway integrity audits.

The operating principle:

> Transparent to users. Fair to suppliers. We only stand with evidence.

## What It Checks

TokenAuditor Verified Gateway focuses on AI API gateways, routers, and
aggregators. The audit path asks:

1. What AI routes, gateways, aggregators, and model aliases does this project
   appear to use?
2. Do redacted traces show routing, fallback, token, latency, schema, or
   tool-call anomalies?
3. Does a route appear consistent with the claimed model identity?
4. Does a current quality window suggest material degradation from baseline?
5. Should the workflow stay in `Watch`, move to `Sample`, or require a `Probe`
   plan?
6. Should a proposed tool call be allowed, warned, blocked, or escalated for
   human approval?

The output should be an evidence memo, not a casual accusation.

## MCP Tools

The v0.1.7 MCP server exposes fourteen tools:

- `discover_routes`: find likely AI API routes from code and config without
  reading secret values.
- `audit_redacted_trace`: inspect route metadata such as provider host, claimed
  model, latency, usage, retry, fallback, finish reason, and tool schema hash.
- `screen_tool_call`: flag dangerous tool-call patterns such as remote script
  execution, package installs, credential access, and unexpected outbound
  domains.
- `evaluate_sampling_policy`: evaluate deterministic roadside sampling for a
  redacted event hash without storing raw content.
- `roadside_screen_tool_call`: screen a tool call, apply roadside sampling,
  write eligible metadata-only evidence, and optionally generate a local report
  without executing the tool call.
- `compare_model_identity`: compare redacted direct-provider and aggregator-route
  summaries for suspected model substitution.
- `evaluate_degradation_window`: compare baseline and current quality windows
  for coding, reasoning, tool use, latency, retry, token efficiency, and
  cost-per-success drift.
- `generate_probe_plan`: create a local, user-approved probe plan without
  running active probes.
- `policy_gate_check`: return `allow`, `warn`, `require_approval`, or `block`
  for route-mediated agent operations.
- `append_transparency_event`: write local append-only, redacted, hash-based
  evidence events.
- `generate_local_report`: generate a local `TokenAuditor Route Risk Memo`.
- `diagnose_codex_integration`: check whether Codex is configured to use
  TokenAuditor, how it is launched, and whether local evidence paths exist.
- `summarize_local_events`: summarize local JSONL events without returning raw
  events or secret values.
- `plan_secret_use`: plan a Secret Broker path for authorized secret use without
  reading the source credential file.

## For Codex Users

Ask Codex to call `diagnose_codex_integration` when you need to know whether
this machine is using the npm package or a local pinned `dist/src/server.js`.
Ask for `summarize_local_events` when you want to know why the latest operation
blocked or required approval. Use `plan_secret_use` when you approve use of a
key from another local project but do not want Codex to read, print, or store
the secret value.

## Safety Boundary

TokenAuditor is designed to be secret-blind and local-first by default.

- No API keys required.
- No default `.env` value reading.
- No raw prompt, response, customer conversation, credential, or production log
  upload.
- No active probes unless the user approves a probe plan.
- Redaction before analysis or logging.
- Evidence before accusation: do not claim supplier misconduct from a single
  anomaly.

Default audit policy:

```text
100% lightweight metadata visibility
1% deterministic baseline deep-audit sampling for low-risk events
5% maximum deep-audit ceiling for non-suspicious events
0% secret collection
0 active probes without explicit user consent
```

## Quick Start

Use `npx` directly:

```bash
npx -y tokenauditor
```

For Codex:

```toml
[mcp_servers.tokenauditor]
command = "npx"
args = ["-y", "tokenauditor"]
startup_timeout_sec = 20
tool_timeout_sec = 60
```

For Claude Desktop or Cursor:

```json
{
  "mcpServers": {
    "tokenauditor": {
      "command": "npx",
      "args": ["-y", "tokenauditor"]
    }
  }
}
```

More setup snippets:

```text
mcp/docs/client-setup.md
```

## Local Development

Website preview:

```bash
npm install
npm run dev
```

MCP package:

```bash
cd mcp
npm install
npm test
npm run smoke
npm run demo
```

Verify the website:

```bash
npm run test:e2e
```

## Evidence Bundle

Every meaningful audit should produce a local evidence bundle with:

- audit scope
- supplier or route label
- claimed model or route
- observed model, fingerprint, or drift signals
- redacted trace summary
- sampling policy and sampling decision
- policy decision
- evidence classes
- sample size
- time window
- confidence
- limitations
- reproduction steps
- redaction statement
- supplier response status when applicable

The purpose is to make disagreements concrete. A supplier should be able to
inspect the scope, reproduce the test where possible, and respond to the
evidence.

## Research Foundation

The first wedge is informed by "Your Agent Is Mine: Measuring Malicious
Intermediary Attacks on the LLM Supply Chain"
(`https://arxiv.org/abs/2604.08407`).

The practical lesson is that LLM API routers, gateways, and aggregators can
become application-layer intermediaries between the user's agent and the
upstream model. In that position they may observe, delay, rewrite, inject, or
substitute behavior in plaintext agent payloads.

TokenAuditor starts by making that risk locally inspectable and reproducible.

## Current Scope

In scope for v0:

- router and gateway route discovery
- redacted trace auditing
- model identity and degradation-window comparison
- dangerous tool-call screening
- local transparency events and local report generation

Out of scope for v0:

- remote MCP hosting
- production traffic proxying
- raw trace upload
- public supplier ranking
- definitive fraud claims from single samples

## Project Docs

- Whitepaper: `WHITEPAPER.md`
- MCP specification: `MCP_SPEC.md`
- Aggregator Integrity Playbook: `docs/aggregator-integrity-playbook.md`
- MCP package: `mcp/`
- MCP client setup: `mcp/docs/client-setup.md`
- Release notes: `mcp/RELEASE_NOTES.md`
- Roadmap: `ROADMAP.md`
- Security policy: `SECURITY.md`
- Contributing guide: `CONTRIBUTING.md`

## Contributing

Good early contributions:

- add redacted route trace examples
- propose model identity or degradation probes
- improve route discovery for LiteLLM, OpenRouter, Vercel AI SDK, LangChain, or
  OpenAI-compatible gateways
- improve the `Watch / Sample / Probe` rubric
- open a real route-audit story without exposing secrets

Please do not post API keys, private prompts, customer conversations, private
source code, credentials, or production logs in public issues.

## License

MIT
