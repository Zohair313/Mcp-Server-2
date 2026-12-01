/**
 * Regex-based secret redactor masking sensitive tokens, keys, passwords,
 * database URLs, and emails before sending log data to MCP clients.
 */

const REDACTION_PATTERNS = [
  // Database connection strings: scheme://user:password@host...
  {
    regex: /((?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql):\/\/[^\s:@/]+:)[^\s@]+(@)/gi,
    replace: "$1[REDACTED_PASSWORD]$2"
  },
  // Bearer tokens in headers or logs
  {
    regex: /\bBearer\s+[A-Za-z0-9_\-\.~+/]+=*/gi,
    replace: "Bearer [REDACTED_BEARER_TOKEN]"
  },
  // OpenAI, Anthropic, Stripe, and generic sk- keys
  {
    regex: /\bsk-(?:live_|test_|ant-)?[a-zA-Z0-9_\-]{20,}\b/g,
    replace: "[REDACTED_API_KEY]"
  },
  // Google Cloud / Firebase API keys (AIza...)
  {
    regex: /\bAIza[0-9A-Za-z\-_]{30,45}\b/g,
    replace: "[REDACTED_API_KEY]"
  },
  // GitHub Personal Access Tokens and App Tokens
  {
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[a-zA-Z0-9]{30,}\b/g,
    replace: "[REDACTED_GITHUB_TOKEN]"
  },
  {
    regex: /\bgithub_pat_[a-zA-Z0-9_]{30,}\b/g,
    replace: "[REDACTED_GITHUB_TOKEN]"
  },
  // AWS Access Key IDs
  {
    regex: /\bAKIA[0-9A-Z]{16}\b/g,
    replace: "[REDACTED_AWS_KEY]"
  },
  // Key-value pair secrets in JSON or text (password, secret, apiKey, token)
  {
    regex: /(["']?(?:api[_-]?key|access[_-]?token|auth[_-]?token|secret[_-]?key|client[_-]?secret|password|passwd|pwd)["']?\s*[:=]\s*["'])([^"'\r\n,;}{]+)(["']?)/gi,
    replace: "$1[REDACTED_SECRET]$3"
  },
  // Email addresses
  {
    regex: /\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g,
    replace: "[REDACTED_EMAIL]"
  }
];

export function redactSecrets(text: string): string {
  if (!text) return "";
  let redacted = text;
  for (const { regex, replace } of REDACTION_PATTERNS) {
    redacted = redacted.replace(regex, replace);
  }
  return redacted;
}
