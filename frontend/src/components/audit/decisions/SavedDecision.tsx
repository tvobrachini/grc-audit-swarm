import type { DecisionRef } from "@/api/client";
import { DECISION_LABELS } from "@/api/status";

// Keys of DecisionRef.values, see RecordDecisionRequest in src/api/models.py.
const VALUE_LABELS: Record<string, string> = {
  tod_conclusion: "ToD conclusion",
  toe_conclusion: "ToE conclusion",
  classification: "Classification",
  likelihood: "Likelihood",
  magnitude: "Magnitude",
  criteria: "Criteria",
  condition: "Condition",
  cause: "Cause",
  effect: "Effect",
  recommendation: "Recommendation",
  text: "Response",
  agreement: "Agreement",
  received_from: "Received from",
  received_on: "Received on",
  action_owner_role: "Action owner (role)",
  target_date: "Target date",
  conclusion: "Conclusion",
  status: "Status",
  verified_on: "Verified on",
  evidence_vault_id: "Evidence Vault ID",
};

/** What the reviewer recorded, read back after saving. A decision with no
 * values and no rationale (a plain sign-off) has nothing to show. */
export function SavedDecision({ decision }: { decision: DecisionRef | null | undefined }) {
  if (!decision) return null;
  const rows = Object.entries(decision.values).map(([key, value]) => [
    VALUE_LABELS[key] ?? key,
    value,
  ]);
  if (decision.rationale) rows.push(["Rationale", decision.rationale]);
  if (rows.length === 0) return null;
  const label = DECISION_LABELS[decision.decision_type] ?? decision.decision_type;
  return (
    <div
      role="group"
      aria-label={`Recorded ${label.toLowerCase()}`}
      className="space-y-1 border-l-2 border-[var(--color-border)] pl-3 text-[11px]"
    >
      <p className="text-[var(--color-text-muted)]">
        <span className="font-semibold">{label}</span> — {decision.decided_by},{" "}
        {new Date(decision.decided_at).toLocaleString()}
      </p>
      {rows.map(([name, value]) => (
        <p
          key={name}
          className="whitespace-pre-wrap break-words text-[var(--color-text-secondary)]"
        >
          <span className="text-[var(--color-text-muted)]">{name}: </span>
          {value}
        </p>
      ))}
    </div>
  );
}
