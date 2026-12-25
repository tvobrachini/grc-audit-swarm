/** Helpers over the backend AuditStatus strings (src/swarm/state/machine.py). */

export type PhaseProblem = { kind: "qa_rejected" | "error"; phase: number };

/** QA_REJECTED_PHASE_n / ERROR_PHASE_n → {kind, phase}; otherwise null. */
export function phaseProblem(status: string): PhaseProblem | null {
  const m = /^(QA_REJECTED|ERROR)_PHASE_([123])$/.exec(status);
  if (!m) return null;
  return { kind: m[1] === "QA_REJECTED" ? "qa_rejected" : "error", phase: Number(m[2]) };
}

export const PHASE_LABELS: Record<number, string> = {
  1: "Planning",
  2: "Fieldwork",
  3: "Reporting",
};

/** Reviewer decision types (DecisionType in client.ts) as shown to people. */
export const DECISION_LABELS: Record<string, string> = {
  sign_off: "Sign-off",
  challenge: "Challenge",
  classify: "Classification",
  scope_limitation: "Scope limitation",
  writeup: "Write-up",
  management_response: "Management response",
  engagement_conclusion: "Engagement conclusion",
  remediation_verification: "Remediation verification",
};

/** Whether "No exception" rests on the design alone. Mirrors
 * swarm.review_policy.design_only. */
function designOnly(result: string, toe?: string | null): boolean {
  return result === "No exception" && toe === "Not tested";
}

/** The result as shown to people. Mirrors swarm.review_policy.result_text. */
export function resultText(result: string, toe?: string | null): string {
  return designOnly(result, toe) ? `${result} (design only; operation not tested)` : result;
}

/** Whether a finding can be reported as a scope limitation. Mirrors
 * swarm.review_policy.scope_limitation_allowed. */
export function leavesUntested(result: string, toe?: string | null): boolean {
  return result === "Not tested" || designOnly(result, toe);
}
