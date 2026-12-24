import { AlertTriangle, X } from "lucide-react";
import { useUnsavedWork } from "@/hooks/unsavedWork";

/** Failures of actions on an audit that was no longer on screen to show them. */
export function ActionFailures() {
  const { failures, dismissFailure } = useUnsavedWork();
  return failures.map((f) => (
    <div key={f.id} className="px-6 pt-3">
      <div
        role="alert"
        className="flex items-start gap-2 rounded-lg border border-red-700/40 bg-red-900/10 px-3 py-2 text-xs"
      >
        <AlertTriangle size={14} className="mt-0.5 shrink-0 text-red-400" />
        <div className="min-w-0 flex-1">
          <p className="font-medium text-red-300">
            {f.auditName}: {f.action} failed
          </p>
          <p className="mt-0.5 break-words text-[var(--color-text-secondary)]">
            {f.message} Open that audit to try again.
          </p>
        </div>
        <button
          onClick={() => dismissFailure(f.id)}
          aria-label="Dismiss"
          className="rounded p-1 text-[var(--color-text-muted)] hover:text-[var(--color-text-primary)]"
        >
          <X size={12} />
        </button>
      </div>
    </div>
  ));
}
