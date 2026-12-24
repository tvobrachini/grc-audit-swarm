import { AlertTriangle, RotateCcw } from "lucide-react";
import { ApiError, describeError } from "@/api/client";

function reason(error: unknown): string {
  // A 5xx body can be a proxy's HTML error page, so only its status is shown.
  if (error instanceof ApiError) {
    return error.status >= 500 ? `The server answered with error ${error.status}.` : describeError(error);
  }
  return "The server did not respond.";
}

/** A failed load, with a way to try again. `error` is null while a retry of
 * a load that never succeeded is in flight. */
export function LoadError({
  title,
  error,
  onRetry,
}: {
  title: string;
  error: unknown;
  onRetry: () => void;
}) {
  return (
    <div
      role="alert"
      className="flex items-start gap-2 rounded-lg border border-red-700/40 bg-red-900/10 px-3 py-2 text-xs"
    >
      <AlertTriangle size={14} className="mt-0.5 shrink-0 text-red-400" />
      <div className="min-w-0 flex-1">
        <p className="font-medium text-red-300">{title}</p>
        <p className="mt-0.5 break-words text-[var(--color-text-secondary)]">
          {error ? reason(error) : "Trying again…"}
        </p>
        <button
          onClick={onRetry}
          className="mt-2 flex items-center gap-1.5 rounded border border-[var(--color-border)] px-2 py-1 text-[var(--color-text-primary)] hover:bg-[var(--color-bg-elevated)]"
        >
          <RotateCcw size={12} />
          Retry
        </button>
      </div>
    </div>
  );
}
