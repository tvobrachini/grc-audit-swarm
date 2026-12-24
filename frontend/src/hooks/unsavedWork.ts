import { createContext, useContext, useEffect, useRef } from "react";
import { describeError, type SessionDetail } from "@/api/client";

/** An action that failed after its form had left the screen. */
export interface ActionFailure {
  id: number;
  sessionId: string;
  auditName: string;
  action: string;
  message: string;
}

/** What the reviewer typed but has not saved, and failures nobody saw, for
 * every audit opened in this tab. In memory only: never in browser storage.
 * Draft keys start with "<session_id>/", so clearing "<session_id>/" forgets
 * one audit. */
export interface UnsavedWork {
  drafts: Record<string, unknown>;
  setDraft: (key: string, value: unknown) => void;
  clearDrafts: (prefix: string) => void;
  failures: ActionFailure[];
  addFailure: (failure: Omit<ActionFailure, "id">) => void;
  dismissFailure: (id: number) => void;
}

export const UnsavedWorkContext = createContext<UnsavedWork | null>(null);

export function useUnsavedWork(): UnsavedWork {
  const ctx = useContext(UnsavedWorkContext);
  if (!ctx) throw new Error("useUnsavedWork needs an UnsavedWorkProvider");
  return ctx;
}

/** useState whose value outlives the component, until clearDrafts(). */
export function useDraft<T>(key: string, initial: T): [T, (value: T) => void] {
  const { drafts, setDraft } = useUnsavedWork();
  return [key in drafts ? (drafts[key] as T) : initial, (value) => setDraft(key, value)];
}

/** For a mutation's onError: hands the failure to the app-level list when the
 * component that would have shown it is gone (the reviewer switched audits). */
export function useReportFailure(session: SessionDetail) {
  const { addFailure } = useUnsavedWork();
  const mounted = useRef(false);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);
  return (action: string, error: unknown) => {
    if (mounted.current) return;
    addFailure({
      sessionId: session.session_id,
      auditName: session.name,
      action,
      message: describeError(error),
    });
  };
}
