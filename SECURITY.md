# Security Policy

TokenAuditor.ai is about auditing trust. Treat every trace and route example as
potentially sensitive.

## Do Not Share

- API keys or tokens
- private prompts or customer conversations
- source code from private repositories
- credentials, cookies, headers, or cloud account identifiers
- full production logs

## Safe Report Shape

Prefer reports like:

```json
{
  "provider_host": "example-aggregator.invalid",
  "claimed_model": "gpt-4.1",
  "task_type": "classification",
  "input_tokens_bucket": "10k-50k",
  "latency_ms_bucket": "1000-2500",
  "finish_reason": "stop",
  "tool_schema_hash": "sha256:...",
  "response_length_bucket": "500-1000",
  "secret_values": "redacted"
}
```

## Vulnerability Reports

For now, open a GitHub issue with a minimal redacted reproduction and mark it as
security-sensitive in the title. Do not include secrets. If a report requires
private handling, say so in the issue without posting the sensitive details.
