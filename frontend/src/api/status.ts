/** Helpers over the backend AuditStatus strings (src/swarm/state/machine.py). */

import type { FindingConclusions, SessionDetail } from "@/api/client";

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

/** Whether the trail approves the gate's artifact, once the phase is over: an
 * approval counts until its phase is sent back. */
export function approvalNote(session: SessionDetail, gate: number): string {
  const label = `Gate ${gate} (${PHASE_LABELS[gate]})`;
  const returned = `Return for rework (${PHASE_LABELS[gate]})`;
  const last = session.approval_trail.findLast(
    (e) => e?.gate === label || e?.gate === returned
  );
  return last?.gate === label
    ? `Approved at Gate ${gate}.`
    : `No approval in force at Gate ${gate}.`;
}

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

/** What "No exception" leaves out ("" if nothing). Mirrors
 * swarm.review_policy.untested_part. */
function untestedPart(result: string, tod?: string | null, toe?: string | null): string {
  if (result !== "No exception") return "";
  if (toe === "Not tested") return "design only; operation not tested";
  return tod === "Not tested" ? "operation only; design not tested" : "";
}

/** The result as shown to people. Mirrors swarm.review_policy.result_text. */
export function resultText(result: string, tod?: string | null, toe?: string | null): string {
  const part = untestedPart(result, tod, toe);
  return part ? `${result} (${part})` : result;
}

/** Whether a finding can be reported as a scope limitation. Mirrors
 * swarm.review_policy.scope_limitation_allowed. */
export function leavesUntested({ result, tod_conclusion, toe_conclusion }: FindingConclusions) {
  return result === "Not tested" || untestedPart(result, tod_conclusion, toe_conclusion) !== "";
}
