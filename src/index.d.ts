export interface InspectionResult {
  safe: boolean;
  score: number;
  threshold: number;
  matchedRules: string[];
}

export interface RedactionFinding {
  type: string;
  placeholder: string;
  original: string;
}

export interface RedactionResult {
  text: string;
  findings: RedactionFinding[];
}

export interface GuardResult {
  safe: boolean;
  score: number;
  matchedRules: string[];
  sanitizedText: string;
  redactions: RedactionFinding[];
}

export function inspectPrompt(input: string, options?: { threshold?: number }): InspectionResult;
export function redactPii(input: string, options?: { types?: string[] }): RedactionResult;
export function guardPrompt(input: string, options?: { threshold?: number; types?: string[] }): GuardResult;
