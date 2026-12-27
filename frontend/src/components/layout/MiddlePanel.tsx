import { useEffect, useState } from "react";
import { flushSync } from "react-dom";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { clsx } from "clsx";
import { Trash2 } from "lucide-react";
import {
  api,
  describeError,
  getReviewerToken,
  type SessionDetail,
  type AuditEvent,
} from "@/api/client";
import { phaseProblem } from "@/api/status";
import { PhaseBar } from "@/components/ui/PhaseBar";
import { AgentFeed } from "@/components/audit/AgentFeed";
import { RACMTree } from "@/components/audit/RACMTree";
import { FindingsBoard } from "@/components/audit/FindingsBoard";
import { ReportView } from "@/components/audit/ReportView";
import { PhaseRecovery } from "@/components/audit/PhaseRecovery";
import { AuditSettings } from "@/components/audit/AuditSettings";
import { ExportBar } from "@/components/audit/ExportBar";
import {
  draftScope,
  findingCardKey,
  useReportFailure,
  useUnsavedWork,
} from "@/hooks/unsavedWork";

interface Props {
  session: SessionDetail;
  events: AuditEvent[];
  onDeleted: (sessionId: string) => void;
}

const DRAFT_FIELD = { 1: "racm_plan", 2: "working_papers", 3: "final_report" } as const;

function ArtifactView({ session, phase }: { session: SessionDetail; phase: number }) {
  if (phase === 1) return <RACMTree session={session} />;
  if (phase === 2) return <FindingsBoard session={session} />;
  return <ReportView session={session} />;
}

const REVIEW_VIEWS = [
  { phase: 3, label: "Report" },
  { phase: 2, label: "Fieldwork" },
  { phase: 1, label: "Plan" },
];

/** The report with the fieldwork and plan behind it, at Gate 3 and after.
 * Only one is mounted at a time: they share element ids, and text typed in
 * their forms is kept in UnsavedWorkProvider. */
function ReviewViews({ session }: { session: SessionDetail }) {
  const [shown, setShown] = useState(3);
  const { setDraft } = useUnsavedWork();

  const openFinding = (controlId: string) => {
    // Flushed, so the card is on the page to scroll to.
    flushSync(() => {
      setDraft(findingCardKey(session, controlId), true);
      setShown(2);
    });
    const card = document.getElementById(`decision-finding-${controlId}`);
    card?.scrollIntoView({ block: "start" });
    card?.querySelector("button")?.focus({ preventScroll: true });
  };

  return (
    <div className="flex h-full flex-col gap-4">
      <div
        role="group"
        aria-label="View"
        className="flex shrink-0 border-b border-[var(--color-border)]"
      >
        {REVIEW_VIEWS.map(({ phase, label }) => (
          <button
            key={phase}
            type="button"
            aria-pressed={shown === phase}
            onClick={() => setShown(phase)}
            className={clsx(
              "border-b-2 px-3 py-2 text-xs font-medium",
              shown === phase
                ? "border-violet-500 text-violet-400"
                : "border-transparent text-[var(--color-text-muted)] hover:text-[var(--color-text-secondary)]"
            )}
          >
            {label}
          </button>
        ))}
      </div>
      <div className="min-h-0 flex-1">
        {shown === 3 ? (
          <ReportView session={session} onOpenFinding={openFinding} />
        ) : (
          <ArtifactView session={session} phase={shown} />
        )}
      </div>
    </div>
  );
}

/** Keyed by audit and artifact versions: text typed about one (a challenge, a
 * justification) must never be on screen, or submittable, on another. Drafts
 * are kept in UnsavedWorkProvider; those about a replaced artifact are dropped. */
export function MiddlePanel(props: Props) {
  const { session } = props;
  const { keepDrafts } = useUnsavedWork();
  const scopes = [1, 2, 3].map((phase) => draftScope(session, phase));
  useEffect(() => {
    keepDrafts(
      session.session_id,
      [1, 2, 3].map((phase) => draftScope(session, phase))
    );
  }, [session, keepDrafts]);
  return <AuditPanel key={scopes.join()} {...props} />;
}

function AuditPanel({ session, events, onDeleted }: Props) {
  const { status, phase } = session;
  const problem = phaseProblem(status);
  const qc = useQueryClient();
  const { clearDrafts } = useUnsavedWork();
  const reportFailure = useReportFailure(session);

  const del = useMutation({
    mutationFn: (deletedBy: string) => api.sessions.delete(session.session_id, deletedBy),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["sessions"] });
      clearDrafts(`${session.session_id}/`);
      onDeleted(session.session_id);
    },
    onError: (error) => reportFailure("Deleting the audit", error),
  });

  const hasRejectedDraft =
    problem?.kind === "qa_rejected" &&
    session[DRAFT_FIELD[problem.phase as 1 | 2 | 3]] !== null;

  // Mirrors the backend's _has_sign_off (src/api/routers/sessions.py): once
  // any gate has been approved, or the audit is completed, deletion is
  // refused so the approved work and its trail are kept.
  const hasSignOff =
    status === "COMPLETED" ||
    phase >= 2 ||
    session.approval_trail.some((e) => e?.action === "gate_approval");
  const deleteDisabled = del.isPending || status.startsWith("RUNNING_PHASE") || hasSignOff;
  const deleteTitle = hasSignOff
    ? "Cannot delete: a gate has been approved (or the audit is complete), so this audit and its approval trail are kept."
    : "Delete this audit";

  return (
    <div className="flex h-full flex-1 flex-col overflow-hidden">
      <div className="flex items-center gap-4 border-b border-[var(--color-border)] px-6 py-3">
        <div className="flex-1 min-w-0">
          <div className="flex items-center gap-2">
            <h2 className="truncate text-sm font-semibold text-[var(--color-text-primary)]">
              {session.name}
            </h2>
            {session.self_review && (
              <span
                title={
                  session.self_review_reason
                    ? `Self-review mode: ${session.self_review_reason}`
                    : "Self-review mode enabled at creation (IIA 15.1)."
                }
                className="shrink-0 rounded border border-amber-700/60 bg-amber-900/30 px-1.5 py-0.5 text-[10px] font-medium text-amber-300"
              >
                Self-review mode
              </span>
            )}
          </div>
          {session.prepared_by && (
            <p className="truncate text-[11px] text-[var(--color-text-muted)]">
              Prepared by {session.prepared_by}
            </p>
          )}
        </div>
        <PhaseBar phase={phase} status={status} />
        <button
          title={deleteTitle}
          onClick={() => {
            // The server records who deletes a draft (or takes it from the
            // reviewer token, when those are configured).
            const who = window.prompt(
              `Delete "${session.name}"? This cannot be undone.\n\nType your name to confirm:`
            );
            if (who === null) return;
            if (!who.trim() && !getReviewerToken()) {
              window.alert("Enter your name to delete this audit.");
              return;
            }
            del.mutate(who.trim());
          }}
          disabled={deleteDisabled}
          className="rounded p-1 text-[var(--color-text-muted)] hover:bg-[var(--color-bg-elevated)] hover:text-red-400 disabled:opacity-30"
        >
          <Trash2 size={14} />
        </button>
      </div>
      {del.isError && (
        <p role="alert" className="px-6 py-1 text-xs text-red-400">
          {describeError(del.error)}
        </p>
      )}

      <AuditSettings session={session} />
      <ExportBar session={session} />

      <div className="flex-1 overflow-y-auto p-6">
        {status.startsWith("RUNNING_PHASE") && (
          <AgentFeed events={events} phase={phase} />
        )}

        {status === "WAITING_HUMAN_GATE_1" && <RACMTree session={session} />}

        {status === "WAITING_HUMAN_GATE_2" && <FindingsBoard session={session} />}

        {(status === "WAITING_HUMAN_GATE_3" || status === "COMPLETED") && (
          <ReviewViews session={session} />
        )}

        {problem && (
          <div className="flex flex-col gap-4">
            <PhaseRecovery session={session} problem={problem} />
            {hasRejectedDraft && (
              <div className="rounded-xl border border-dashed border-red-700/60 p-4">
                <p className="mb-3 text-[11px] font-semibold text-red-400">
                  Rejected draft — not approved (kept for review)
                </p>
                <ArtifactView session={session} phase={problem.phase} />
              </div>
            )}
          </div>
        )}

        {status === "WAITING_FOR_SCOPE" && (
          <div className="flex h-40 items-center justify-center text-sm text-[var(--color-text-muted)]">
            Waiting for scope input...
          </div>
        )}
      </div>
    </div>
  );
}
