import { createContext, useContext, useEffect, useRef } from "react";
import { describeError, type SessionDetail } from "@/api/client";

/** An action that failed after its form had left the screen. */
export interface ActionFailure {
  id: number;
  auditName: string;
  action: string;
  message: string;
  hint: string;
}

/** What the reviewer typed but has not saved, and failures nobody saw, for
 * every audit opened in this tab. In memory only: never in browser storage.
 * Draft keys start with draftScope(). */
export interface UnsavedWork {
  drafts: Record<string, unknown>;
  setDraft: (key: string, value: unknown) => void;
  /** Forgets the drafts under a prefix. Given the drafts as they were when a
   * save was submitted, keeps them if any was edited since. */
  clearDrafts: (prefix: string, submitted?: Record<string, unknown>) => void;
  /** Forgets an audit's drafts outside these scopes. */
  keepDrafts: (sessionId: string, scopes: string[]) => void;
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

/** Prefix for drafts about the artifact of one phase. It holds the id of the
 * phase's latest generation run, which changes on every re-run (rework, QA
 * retry, retry after an error) and on nothing else, so text written about one
 * version of an artifact never shows up on another. */
export function draftScope(session: SessionDetail, phase: number): string {
  const run = session.generation_runs?.filter((r) => r.phase === phase).at(-1);
  return `${session.session_id}/${phase}:${run?.run_id ?? ""}/`;
}

/** Draft key for whether a finding's card on the fieldwork board is open. */
export function findingCardKey(session: SessionDetail, controlId: string): string {
  return `${draftScope(session, 2)}card/${controlId}`;
}

/** useState whose value outlives the component, until clearDrafts(). */
export function useDraft<T>(key: string, initial: T): [T, (value: T) => void] {
  const { drafts, setDraft } = useUnsavedWork();
  return [key in drafts ? (drafts[key] as T) : initial, (value) => setDraft(key, value)];
}

/** For a mutation's onError: hands the failure to the app-level list when the
 * component that would have shown it is gone (the reviewer switched audits). */
export function useReportFailure(
  audit: { name: string },
  hint = "Open that audit to try again."
) {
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
      auditName: audit.name,
      action,
      message: describeError(error),
      hint,
    });
  };
}
