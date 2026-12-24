import { useState } from "react";
import { useAuditDetail } from "@/hooks/useAuditDetail";
import { useAuditStream } from "@/hooks/useAuditStream";
import { AuditSidebar } from "@/components/layout/AuditSidebar";
import { MiddlePanel } from "@/components/layout/MiddlePanel";
import { InspectorPanel } from "@/components/layout/InspectorPanel";
import { ActionFailures } from "@/components/ui/ActionFailures";
import { LoadError } from "@/components/ui/LoadError";
import { ReviewerIdentityProvider } from "@/hooks/ReviewerIdentityProvider";
import { UnsavedWorkProvider } from "@/hooks/UnsavedWorkProvider";

/** The reviewer's identity and unsaved work live here, above the audit on
 * screen, so both survive switching audits. */
export default function App() {
  return (
    <ReviewerIdentityProvider>
      <UnsavedWorkProvider>
        <AppLayout />
      </UnsavedWorkProvider>
    </ReviewerIdentityProvider>
  );
}

function AppLayout() {
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const { data: session, isError, isFetched, error, refetch } = useAuditDetail(selectedId);
  const events = useAuditStream(selectedId);

  return (
    <div className="flex h-screen overflow-hidden bg-[var(--color-bg-base)]">
      <AuditSidebar selectedId={selectedId} onSelect={setSelectedId} />

      <div className="flex min-w-0 flex-1 flex-col">
        <ActionFailures />
        {session ? (
          <>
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
              onDeleted={(id) => setSelectedId((current) => (current === id ? null : current))}
            />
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
      {session && <InspectorPanel session={session} events={events} />}
    </div>
  );
}
