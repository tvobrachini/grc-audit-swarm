/** Mirrors the limits of the API: audit_period in src/api/models.py,
 * normalize_mask_terms in src/swarm/masking.py, the region rules in
 * src/swarm/tools/scope.py and the account ID in src/swarm/aws_identity.py.
 * The server enforces them. */
import type { AppConfig, FieldworkTool } from "./client";

export const MAX_AUDIT_PERIOD = 200;
export const MAX_MASK_TERMS = 50;
export const MAX_MASK_TERM_LENGTH = 200;
export const MAX_AWS_REGIONS = 20;

const REGION = /^(?:[a-z]{2}|eusc)(?:-[a-z]+)+-[0-9]+$/;
const ACCOUNT_ID = /^(?:\d{12}|\d{4}-\d{4}-\d{4})$/;

export function auditPeriodProblem(period: string): string | null {
  // By code point and without the spaces around it, as the server counts.
  const length = [...period.trim()].length;
  return length > MAX_AUDIT_PERIOD
    ? `At most ${MAX_AUDIT_PERIOD} characters; there are ${length}.`
    : null;
}

/** One term per line, as a term may hold a comma ("Acme, Inc."). */
export function parseMaskTerms(text: string): string[] {
  const terms = new Map<string, string>();
  for (const line of text.split("\n")) {
    const term = line.trim();
    if (term && !terms.has(term.toLowerCase())) terms.set(term.toLowerCase(), term);
  }
  return [...terms.values()];
}

export function maskTermsProblem(terms: string[]): string | null {
  if (terms.length > MAX_MASK_TERMS) {
    return `At most ${MAX_MASK_TERMS} terms; there are ${terms.length}.`;
  }
  // By code point, as the server counts.
  const long = terms.findIndex((term) => [...term].length > MAX_MASK_TERM_LENGTH);
  return long < 0
    ? null
    : `Term ${long + 1} is longer than ${MAX_MASK_TERM_LENGTH} characters.`;
}

export function parseRegions(text: string): string[] {
  return [...new Set(text.toLowerCase().split(/[\s,;]+/).filter(Boolean))];
}

export function regionsProblem(regions: string[]): string | null {
  const invalid = regions.find((region) => !REGION.test(region));
  if (invalid) return `"${invalid}" is not an AWS region name such as us-east-1.`;
  return regions.length > MAX_AWS_REGIONS
    ? `At most ${MAX_AWS_REGIONS} regions; there are ${regions.length}.`
    : null;
}

/** Never quotes the value: the account ID must not end up in a message. */
export function accountIdProblem(value: string): string | null {
  return !value.trim() || ACCOUNT_ID.test(value.trim())
    ? null
    : "An AWS account ID has 12 digits (123456789012 or 1234-5678-9012).";
}

/** The tools an audit can be limited to, or null when the server does not say:
 * it is older, and would ignore the account, region and tool limits. */
export function availableTools(config: AppConfig | undefined): FieldworkTool[] | null {
  const tools: unknown = config?.available_tools;
  if (!Array.isArray(tools)) return null;
  return tools.filter(
    (tool): tool is FieldworkTool => typeof (tool as FieldworkTool | null)?.id === "string"
  );
}
