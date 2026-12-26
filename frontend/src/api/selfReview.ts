/** Mirrors src/swarm/review_policy.py (ADR-015). The server enforces these. */
export const MAX_SELF_REVIEW_REASON = 4000;

const INVISIBLE_FILLERS = new Set(["\u115f", "\u1160", "\u3164", "\uffa0"]);

/** Why a self-review reason is not acceptable, or null when it is. */
export function selfReviewReasonProblem(reason: string): string | null {
  const text = reason.trim();
  if (!text) {
    return "A written reason is required when self-review mode is on.";
  }
  if (text.length > MAX_SELF_REVIEW_REASON) {
    return `The reason must be at most ${MAX_SELF_REVIEW_REASON} characters.`;
  }
  for (const ch of text) {
    if (ch === " " || ch === "\n" || ch === "\r" || ch === "\t") continue;
    if (INVISIBLE_FILLERS.has(ch) || /\p{C}/u.test(ch)) {
      return "The reason must not contain invisible or control characters.";
    }
  }
  if (!/[\p{L}\p{N}]/u.test(text)) {
    return "The reason must say, in words, why self-review mode is used — punctuation alone is not a reason.";
  }
  return null;
}

/** Factual IIA 15.1 disclosure shown in reports of self-review audits. */
export function selfReviewDisclosure(reason: string): string {
  const text = reason.trim().split(/\s+/).filter(Boolean).join(" ");
  return (
    "Self-review mode was enabled when this audit was created, allowing " +
    "the preparer to review and approve work and the same person to " +
    "approve Gates 2 and 3. Reason recorded at creation: " +
    `${text || "(not recorded)"}. This is disclosed under IIA Global ` +
    "Internal Audit Standards 15.1."
  );
}
