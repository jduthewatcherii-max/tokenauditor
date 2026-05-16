# Contributing

TokenAuditor.ai is early. The best contributions help us make AI API route
auditing reproducible without asking users for secrets.

## Principles

- Do not ask users to paste API keys, private prompts, credentials, codebases, or
  production logs into public issues.
- Prefer redacted trace shapes, metadata, hashes, and local evidence bundles.
- Avoid claims like "this provider is definitely cheating" unless there is a
  reproducible evidence package and a human review path.
- Keep the Phase 0 wedge narrow: API aggregator route audits, silent model swaps,
  hidden degradation, and safe downgrade suggestions.

## Good First Issues

- Add redacted trace examples.
- Propose a model identity probe.
- Propose a silent degradation probe.
- Improve the `Watch / Sample / Probe` rubric.
- Improve docs for LiteLLM, OpenRouter, Vercel AI SDK, LangChain, or OpenAI-compatible routes.

## Local Setup

```bash
npm install
npm run dev
```

Run checks:

```bash
npm run test:e2e
```

## Pull Request Checklist

- Keep secrets out of fixtures and screenshots.
- Include a short explanation of the route-audit scenario.
- Update docs when changing product language or audit categories.
- Run `npm run test:e2e` before opening a PR.
