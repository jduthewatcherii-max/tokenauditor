# Roadmap

TokenAuditor.ai is now organized around one near-term wedge:

> local-first MCP audits for AI router and gateway integrity.

Long-term areas such as capability tagging, token efficiency, RAG purity,
procurement intelligence, and certification should grow from this evidence
workflow instead of competing with it.

## Phase 0: Evidence Wedge

- Publish the MCP-first npm package, then make the source repo public for the
  launch/promotion window.
- Keep the website focused on the evidence-layer story.
- Maintain `WHITEPAPER.md` as the canonical public thesis.
- Maintain `MCP_SPEC.md` as the canonical engineering protocol.
- Collect redacted route-audit stories from early users.
- Publish a manual report on AI API aggregator route risk with responsible
  disclosure.

## MCP v0.1

Status:

- `tokenauditor@0.1.7` is the current release target.
- Primary user install path: `npx -y tokenauditor`.
- The clean public trust repo is `jduthewatcherii-max/tokenauditor`.
- The private work repo remains separate from the public trust surface.

Specification:

- `MCP_SPEC.md`
- `docs/aggregator-integrity-playbook.md`

Scope:

- `discover_routes`: find likely AI API routes from code, config, dependency names,
  environment variable names, and model strings without reading API key values.
- `audit_redacted_trace`: inspect metadata such as provider host, claimed model,
  latency, usage, finish reason, tool schema hash, retry pattern, and response
  length bucket.
- `screen_tool_call`: flag response-side anomaly patterns such as remote script
  execution, package install, `.env` access, credential-looking arguments, and
  unexpected outbound domains.
- `evaluate_sampling_policy`: evaluate deterministic roadside sampling for a
  redacted event hash without storing raw content.
- `roadside_screen_tool_call`: screen a tool call, apply roadside sampling,
  write eligible metadata-only evidence, and optionally generate a local report
  without executing the tool call.
- `compare_model_identity`: compare redacted direct-provider and aggregator-route
  summaries for suspected model substitution without making a single-sample
  accusation.
- `evaluate_degradation_window`: compare baseline and current quality windows for
  coding, reasoning, tool-use, long-context, latency, token-efficiency, retry,
  and cost-per-success degradation.
- `policy_gate_check`: return `allow`, `warn`, `require_approval`, or `block`
  decisions for route-mediated agent operations.
- `append_transparency_event`: write local append-only, redacted, hash-based
  evidence events.
- `generate_probe_plan`: create a local, user-approved probe plan when sampled
  behavior drifts from baseline.
- `generate_local_report`: write a local evidence memo with `Watch / Sample / Probe`
  guidance.
- `diagnose_codex_integration`: explain local Codex MCP launch mode without
  reading secrets or editing config.
- `summarize_local_events`: summarize redacted local events without returning
  raw JSONL lines or secret values.
- `plan_secret_use`: plan a Secret Broker path without reading the source
  credential file.

Design constraints:

- local-first stdio MCP server before remote MCP
- secret-blind scans by default
- redaction before analysis or logging
- evidence-based risk states instead of one-shot safety claims
- active probes only with user consent
- paid audits do not guarantee passing results
- scoring, ads, affiliate routing, recommendations, and certification remain
  separable

Out of scope for v0.1:

- remote MCP endpoint
- proxying all production traffic
- reading API key values by default
- uploading raw prompts or full logs
- claiming definitive provider fraud from a single sample
- public supplier ranking before evidence standards mature

## Evidence Bundle v0.1

Define and document a minimum evidence bundle:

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

Acceptance criteria:

- evidence bundles can be generated from local transparency events
- raw secrets and raw prompts are absent by default
- sample size, time window, confidence, and limitations are visible in reports
- suppliers have enough scope detail to reproduce or respond where possible

## Verified Gateway v0.2

- Real-world redacted trace schema and fixtures.
- LiteLLM route discovery.
- OpenRouter route discovery.
- Vercel AI SDK route discovery.
- Custom OpenAI-compatible gateway discovery.
- Baseline comparison format for real direct-provider vs aggregator samples.
- Supplier question template for fallback, logging, retention, routing,
  response-side mutation, and active-probe consent.

## Continuous Monitoring v0.3

- Optional local SDK integration or sidecar for metadata capture.
- Route drift windows.
- Model identity and degradation windows.
- Supplier response and remediation status.
- Local-to-shared evidence workflow with explicit user consent.

## Research Backlog

- Live model identity probes.
- Silent degradation probe harnesses.
- Tool-call integrity probes.
- Long-context drift probes.
- Cost-vs-quality downgrade rubrics.
- False-positive and false-negative measurement on real redacted traces.
- Conditional-delivery monitoring strategies.

## Later Audit Surface

- Capability Tagging.
- Harness and Token Efficiency.
- RAG Purity.
- Procurement-grade risk intelligence.
- Certification and continuous audit licensing.
