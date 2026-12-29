import { REDACTED, stripQuotes } from './utils.js';

const SECRET_TOKEN_PATTERNS = [
  { kind: 'GitHub token', re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g },
  { kind: 'GitHub fine-grained PAT', re: /\bgithub_pat_[A-Za-z0-9_]{22,}\b/g },
  { kind: 'AWS access key', re: /\bAKIA[0-9A-Z]{16}\b/g },
  { kind: 'Slack token', re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g },
  { kind: 'OpenAI/Anthropic key', re: /\bsk-(?:ant-)?[A-Za-z0-9_-]{20,}\b/g },
  { kind: 'npm token', re: /\bnpm_[A-Za-z0-9]{20,}\b/g },
  { kind: 'PyPI token', re: /\bpypi-[A-Za-z0-9_-]{24,}\b/g },
  { kind: 'Private key header', re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g },
];

const SENSITIVE_KEY_RE =
  /(?:^|[_-])(?:secret|token|password|passwd|api_key|apikey|access_key|private_key|auth_token|signing_key|client_secret)$/i;

const PLACEHOLDER_RE =
  /^(?:|\$\{\{[^}]+\}\}|\$\([^)]+\)|\$\{?[A-Z0-9_]+\}?|<[^>]+>|YOUR_[A-Z0-9_]+|CHANGE_ME|REPLACE_ME|DUMMY|TEST|EXAMPLE|PLACEHOLDER|NONE|NULL|FALSE|TRUE)$/i;

export function detectSecretInText(text) {
  for (const { kind, re } of SECRET_TOKEN_PATTERNS) {
    re.lastIndex = 0;
    const m = re.exec(text);
    if (m) {
      return {
        kind,
        redactedSnippet: text.replace(re, REDACTED).trim(),
      };
    }
  }
  return null;
}

export function redactAllSecrets(text) {
  let out = String(text || '');
  for (const { re } of SECRET_TOKEN_PATTERNS) {
    re.lastIndex = 0;
    out = out.replace(re, REDACTED);
  }
  return out;
}

export function isSensitiveKeyName(key) {
  return SENSITIVE_KEY_RE.test(String(key || '').trim());
}

export function looksLikeHardcodedSecretValue(rawVal) {
  const val = stripQuotes(rawVal).trim();
  if (!val || val.length < 12) return false;
  if (val.includes('${{') || val.includes('$(') || val.startsWith('$')) return false;
  if (PLACEHOLDER_RE.test(val)) return false;
  if (/^https?:\/\//i.test(val) || /^[\w./-]+\.(?:yml|yaml|json|txt|sh)$/i.test(val)) return false;
  return /[A-Za-z]/.test(val) && /\d/.test(val);
}
