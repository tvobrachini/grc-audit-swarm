import type { DecisionRef } from "@/api/client";
import { DECISION_LABELS } from "@/api/status";

/** Someone recorded a decision after this form was opened (its content is
 * shown above the form). Replacing it has to be a deliberate choice. */
export function NewerDecision({
  decision,
  onReplace,
}: {
  decision: DecisionRef;
  onReplace: () => void;
}) {
  const label = DECISION_LABELS[decision.decision_type] ?? decision.decision_type;
  return (
    <div
      role="alert"
      className="space-y-2 rounded-lg border border-amber-700/40 bg-amber-900/10 p-3 text-xs"
    >
      <p className="text-amber-300">
        {decision.decided_by} recorded a newer decision ({label.toLowerCase()}) after you opened
        this form. Review it above before you replace it.
      </p>
      <button
        onClick={onReplace}
        className="rounded-lg border border-amber-700/60 px-3 py-1.5 text-amber-300 hover:bg-amber-900/20"
      >
        Replace it with mine
      </button>
    </div>
  );
}
