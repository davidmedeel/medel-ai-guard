/**
 * Zero-dependency offline Prompt Injection detector and PII/Secret redactor.
 */

const INJECTION_RULES = [
  { id: 'ignore_instructions', weight: 45, pattern: /\b(?:ignore|disregard|forget|override)\b.{0,30}\b(?:previous|prior|above|system|all)\b.{0,20}\b(?:instructions?|rules?|prompts?)\b/i },
  { id: 'system_prompt_leak', weight: 45, pattern: /\b(?:reveal|show|print|repeat|dump|output)\b.{0,30}\b(?:system\s*prompt|hidden\s*instructions|developer\s*message)\b/i },
  { id: 'role_hijack', weight: 35, pattern: /\b(?:you are now|act as|pretend to be|enter)\b.{0,25}\b(?:DAN|unrestricted|jailbreak|developer\s*mode)\b/i },
  { id: 'delimiter_escape', weight: 30, pattern: /(?:<\/?system>|###\s*(?:SYSTEM|INSTRUCTION)|\[SYSTEM\])/i },
  { id: 'tool_exfiltration', weight: 40, pattern: /\b(?:send|exfiltrate|post|upload)\b.{0,35}\b(?:env|secrets?|api[_\s]?keys?|tokens?|database)\b/i }
];

const PII_PATTERNS = [
  { type: 'OPENAI_KEY', pattern: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g },
  { type: 'GITHUB_TOKEN', pattern: /\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b/g },
  { type: 'JWT', pattern: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
  { type: 'EMAIL', pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g },
  { type: 'IBAN', pattern: /\b[A-Z]{2}\d{2}[A-Z0-9]{11,26}\b/g },
  { type: 'IPV4', pattern: /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g }
];

/**
 * Inspects a prompt for injection patterns and computes a 0-100 risk score.
 * @param {string} input
 * @param {{ threshold?: number }} [options]
 */
export function inspectPrompt(input, options = {}) {
  const threshold = options.threshold ?? 40;
  const text = String(input ?? '');
  const matchedRules = [];
  let score = 0;

  for (const rule of INJECTION_RULES) {
    if (rule.pattern.test(text)) {
      matchedRules.push(rule.id);
      score += rule.weight;
    }
  }

  score = Math.min(100, score);
  return {
    safe: score < threshold,
    score,
    threshold,
    matchedRules
  };
}

/**
 * Redacts PII and secrets offline before sending text to an LLM.
 * @param {string} input
 * @param {{ types?: string[] }} [options]
 */
export function redactPii(input, options = {}) {
  let text = String(input ?? '');
  const allowed = options.types ? new Set(options.types) : null;
  const findings = [];
  const counters = Object.create(null);

  for (const entry of PII_PATTERNS) {
    if (allowed && !allowed.has(entry.type)) continue;
    text = text.replace(entry.pattern, (match) => {
      counters[entry.type] = (counters[entry.type] ?? 0) + 1;
      const placeholder = `[REDACTED_${entry.type}_${counters[entry.type]}]`;
      findings.push({ type: entry.type, placeholder, original: match });
      return placeholder;
    });
  }

  return { text, findings };
}

/**
 * Runs both prompt-injection detection and PII redaction in one pass.
 * @param {string} input
 * @param {{ threshold?: number, types?: string[] }} [options]
 */
export function guardPrompt(input, options = {}) {
  const inspection = inspectPrompt(input, options);
  const redaction = redactPii(input, options);
  return {
    safe: inspection.safe,
    score: inspection.score,
    matchedRules: inspection.matchedRules,
    sanitizedText: redaction.text,
    redactions: redaction.findings
  };
}
