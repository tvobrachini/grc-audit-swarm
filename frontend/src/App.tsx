import { useState } from "react";
import { useAuditDetail } from "@/hooks/useAuditDetail";
import { useAuditStream } from "@/hooks/useAuditStream";
import { AuditSidebar } from "@/components/layout/AuditSidebar";
import { MiddlePanel } from "@/components/layout/MiddlePanel";
import { InspectorPanel } from "@/components/layout/InspectorPanel";
import { LoadError } from "@/components/ui/LoadError";

export default function App() {
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const { data: session, isError, isFetched, error, refetch } = useAuditDetail(selectedId);
  const events = useAuditStream(selectedId);

  return (
    <div className="flex h-screen overflow-hidden bg-[var(--color-bg-base)]">
      <AuditSidebar selectedId={selectedId} onSelect={setSelectedId} />

      {session ? (
        <>
          <div className="flex min-w-0 flex-1 flex-col">
            {isError && (
              <div className="px-6 pt-3">
                <LoadError
                  title="This audit is not updating — what you see may be out of date"
                  error={error}
                  onRetry={() => refetch()}
                />
              </div>
            )}
            <MiddlePanel
              session={session}
              events={events}
              onDeleted={() => setSelectedId(null)}
            />
          </div>
          <InspectorPanel session={session} events={events} />
        </>
      ) : selectedId ? (
        <div className="flex flex-1 items-center justify-center p-6">
          {isFetched ? (
            <LoadError
              title="Could not load this audit"
              error={error}
              onRetry={() => refetch()}
            />
          ) : (
            <p className="text-sm text-[var(--color-text-muted)]">Loading audit…</p>
          )}
        </div>
      ) : (
        <div className="flex flex-1 items-center justify-center">
          <div className="text-center">
            <p className="text-2xl font-semibold text-[var(--color-text-muted)] opacity-20">
              GRC Audit Swarm
            </p>
            <p className="mt-2 text-sm text-[var(--color-text-muted)] opacity-20">
              Select an audit or click + New to begin
            </p>
          </div>
        </div>
      )}
    </div>
  );
}
