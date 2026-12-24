import { useMemo, useState, type ReactNode } from "react";
import { UnsavedWorkContext, type ActionFailure, type UnsavedWork } from "./unsavedWork";

function without(drafts: Record<string, unknown>, keys: string[]) {
  if (keys.length === 0) return drafts;
  return Object.fromEntries(Object.entries(drafts).filter(([key]) => !keys.includes(key)));
}

export function UnsavedWorkProvider({ children }: { children: ReactNode }) {
  const [drafts, setDrafts] = useState<Record<string, unknown>>({});
  const [failures, setFailures] = useState<ActionFailure[]>([]);

  const value = useMemo<UnsavedWork>(
    () => ({
      drafts,
      setDraft: (key, draft) => setDrafts((prev) => ({ ...prev, [key]: draft })),
      clearDrafts: (prefix, submitted) =>
        setDrafts((prev) => {
          const keys = Object.keys(prev).filter((key) => key.startsWith(prefix));
          if (submitted && keys.some((key) => prev[key] !== submitted[key])) return prev;
          return without(prev, keys);
        }),
      keepDrafts: (sessionId, scopes) =>
        setDrafts((prev) =>
          without(
            prev,
            Object.keys(prev).filter(
              (key) =>
                key.startsWith(`${sessionId}/`) && !scopes.some((scope) => key.startsWith(scope))
            )
          )
        ),
      failures,
      addFailure: (failure) =>
        setFailures((prev) => [...prev, { ...failure, id: (prev.at(-1)?.id ?? 0) + 1 }]),
      dismissFailure: (id) => setFailures((prev) => prev.filter((f) => f.id !== id)),
    }),
    [drafts, failures]
  );

  return <UnsavedWorkContext.Provider value={value}>{children}</UnsavedWorkContext.Provider>;
}
