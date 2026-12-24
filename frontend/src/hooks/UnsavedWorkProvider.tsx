import { useMemo, useState, type ReactNode } from "react";
import { UnsavedWorkContext, type ActionFailure, type UnsavedWork } from "./unsavedWork";

export function UnsavedWorkProvider({ children }: { children: ReactNode }) {
  const [drafts, setDrafts] = useState<Record<string, unknown>>({});
  const [failures, setFailures] = useState<ActionFailure[]>([]);

  const value = useMemo<UnsavedWork>(
    () => ({
      drafts,
      setDraft: (key, draft) => setDrafts((prev) => ({ ...prev, [key]: draft })),
      clearDrafts: (prefix) =>
        setDrafts((prev) =>
          Object.fromEntries(Object.entries(prev).filter(([key]) => !key.startsWith(prefix)))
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
