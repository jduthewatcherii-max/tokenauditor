export interface Redaction {
  label: string;
  count: number;
}

export interface RedactionResult {
  text: string;
  redactions: Redaction[];
}

interface Pattern {
  label: string;
  regex: RegExp;
}

const SECRET_PATTERNS: Pattern[] = [
  {
    label: "PEM_PRIVATE_KEY",
    regex: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g
  },
  {
    label: "OPENAI_KEY",
    regex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g
  },
  {
    label: "ANTHROPIC_KEY",
    regex: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g
  },
  {
    label: "GITHUB_TOKEN",
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b/g
  },
  {
    label: "GITLAB_TOKEN",
    regex: /\bglpat-[A-Za-z0-9_-]{20,}\b/g
  },
  {
    label: "HUGGINGFACE_TOKEN",
    regex: /\bhf_[A-Za-z0-9]{24,}\b/g
  },
  {
    label: "NPM_TOKEN",
    regex: /\bnpm_[A-Za-z0-9]{24,}\b/g
  },
  {
    label: "SLACK_BOT_TOKEN",
    regex: /\bxoxb-[0-9]+-[A-Za-z0-9-]{16,}\b/g
  },
  {
    label: "STRIPE_SECRET_KEY",
    regex: /\bsk_(?:live|test)_[A-Za-z0-9]{20,}\b/g
  },
  {
    label: "GOOGLE_API_KEY",
    regex: /\bAIza[A-Za-z0-9_-]{35}\b/g
  },
  {
    label: "AWS_ACCESS_KEY",
    regex: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g
  },
  {
    label: "BEARER_TOKEN",
    regex: /\bBearer\s+[A-Za-z0-9._~+/=-]{20,}\b/g
  },
  {
    label: "JWT",
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g
  },
  {
    label: "SESSION_COOKIE",
    regex: /\b(?:session|sid|auth|token|access_token|refresh_token)=["']?[A-Za-z0-9._~+/=-]{20,}["']?/gi
  },
  {
    label: "WALLET_OR_PRIVATE_KEY",
    regex: /\b0x[a-fA-F0-9]{64}\b/g
  },
  {
    label: "SEED_PHRASE_LIKE",
    regex: /\b(?:[a-z]{3,12}\s+){11,23}[a-z]{3,12}\b/g
  },
  {
    label: "HIGH_ENTROPY_STRING",
    regex: /(?<![/A-Za-z0-9_-])(?=[A-Za-z0-9+=_-]{32,})(?=[A-Za-z0-9+=_-]*[A-Z])(?=[A-Za-z0-9+=_-]*[a-z])(?=[A-Za-z0-9+=_-]*\d)[A-Za-z0-9+=_-]{32,}(?![/A-Za-z0-9_-])/g
  }
];

export function redactSecrets(value: unknown): RedactionResult {
  let text = typeof value === "string" ? value : safeStringify(value);
  const redactions: Redaction[] = [];

  for (const pattern of SECRET_PATTERNS) {
    let count = 0;
    text = text.replace(pattern.regex, (match) => {
      count += 1;
      return replacementFor(pattern.label, match);
    });
    if (count > 0) {
      redactions.push({ label: pattern.label, count });
    }
  }

  return { text, redactions };
}

function safeStringify(value: unknown): string {
  if (value === undefined) {
    return "";
  }

  const seen = new WeakSet<object>();
  const json = JSON.stringify(
    value,
    (_key, nestedValue: unknown) => {
      if (typeof nestedValue === "function" || typeof nestedValue === "symbol") {
        return String(nestedValue);
      }
      if (nestedValue && typeof nestedValue === "object") {
        if (seen.has(nestedValue)) {
          return "[Circular]";
        }
        seen.add(nestedValue);
      }
      return nestedValue;
    },
    2
  );

  return json ?? String(value);
}

export function hasRedactions(result: RedactionResult): boolean {
  return result.redactions.length > 0;
}

function replacementFor(label: string, value: string): string {
  const compact = value.replace(/\s+/g, "");
  const last4 = compact.slice(-4);
  if (last4 && /^[A-Za-z0-9=_-]{4}$/.test(last4)) {
    return `[REDACTED_${label}:last4=${last4}]`;
  }
  return `[REDACTED_${label}]`;
}
