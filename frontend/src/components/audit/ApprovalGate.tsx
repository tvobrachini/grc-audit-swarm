import { useId } from "react";
import { useIsMutating, useMutation, useQueryClient } from "@tanstack/react-query";
import { CheckCircle, ClipboardList, Loader2, Undo2 } from "lucide-react";
import { ApiError, api, describeError } from "@/api/client";
import type { MissingDecision, SessionDetail } from "@/api/client";
import { useReviewerIdentity } from "@/hooks/useReviewerIdentity";
import {
  draftScope,
  useDraft,
  useReportFailure,
  useUnsavedWork,
} from "@/hooks/unsavedWork";

interface Props {
  session: SessionDetail;
}

const GATE_INFO: Record<
  string,
  { gate: number; title: string; desc: string; sodNote: string }
> = {
  WAITING_HUMAN_GATE_1: {
    gate: 1,
    title: "Gate 1 — Planning Review",
    desc: "Review and approve the Risk and Control Matrix (RACM) before fieldwork begins.",
    sodNote: "The preparer of this audit cannot approve this gate.",
  },
  WAITING_HUMAN_GATE_2: {
    gate: 2,
    title: "Gate 2 — Fieldwork Review",
    desc: "Review working papers and findings before the final report is drafted.",
    sodNote: "The preparer of this audit cannot approve this gate.",
  },
  WAITING_HUMAN_GATE_3: {
    gate: 3,
    title: "Gate 3 — Report Review",
    desc: "Final approval of the audit report before issuance.",
    sodNote:
      "Segregation of duties: Gate 3 must be approved by someone other than " +
      "the Gate 2 approver; the preparer cannot approve.",
  },
};

/** Approve, or return for rework with required reviewer notes. */
export function ApprovalGate({ session }: Props) {
  return <ApprovalGateInner key={`${session.session_id}:${session.status}`} session={session} />;
}

/** What the gate will refuse without. Mirrors AuditFlow._check_review_decisions:
 * an audit that needs no decisions still has to report, as a scope limitation,
 * a RACM control without a working paper, and to correct a recorded conclusion
 * that contradicts a classification. */
function missingDecisions({ effective }: SessionDetail, gate: number) {
  const missing = effective?.missing_for_gate[String(gate)];
  if (!effective || effective.decisions_required) return missing;
  return missing?.filter(
    (m) =>
      (m.subject_type === "engagement" && effective.engagement_conclusion) ||
      (m.required.includes("scope_limitation") &&
        effective.findings.some(
          (f) => f.control_id === m.subject_id && f.has_working_paper === false
        ))
  );
}

function ApprovalGateInner({ session }: Props) {
  const qc = useQueryClient();
  const { clearDrafts } = useUnsavedWork();
  const reportFailure = useReportFailure(session);
  const gateInfo = GATE_INFO[session.status];
  const draftKey = `${draftScope(session, gateInfo?.gate)}gate/`;
  const [showReturn, setShowReturn] = useDraft(`${draftKey}showReturn`, false);
  const [notes, setNotes] = useDraft(`${draftKey}notes`, "");
  const [reworkPhase, setReworkPhase] = useDraft(
    `${draftKey}reworkPhase`,
    gateInfo?.gate
  );
  const toFieldwork = gateInfo?.gate === 3 && reworkPhase === 2;
  const nameId = useId();
  const { name, setName, token, setToken } = useReviewerIdentity();
  const missing = gateInfo ? missingDecisions(session, gateInfo.gate) : undefined;
  const selfReview = session.self_review === true;
  const gateNote = !gateInfo
    ? ""
    : selfReview
      ? gateInfo.gate === 3
        ? "Self-review mode: the preparer may approve this gate and may also be the Gate 2 approver. The approval is recorded as self-reviewed and disclosed in the report (IIA 15.1)."
        : "Self-review mode: the preparer may approve this gate. The approval is recorded as self-reviewed and disclosed in the report (IIA 15.1)."
      : gateInfo.sodNote;

  const refresh = () => {
    qc.invalidateQueries({ queryKey: ["sessions"] });
    qc.invalidateQueries({ queryKey: ["session", session.session_id] });
  };

  const approveMutation = useMutation({
    mutationKey: [draftKey, "approve"],
    mutationFn: () =>
      api.sessions.approve(session.session_id, gateInfo.gate, name.trim()),
    onSuccess: () => {
      clearDrafts(draftKey);
      // Immediately update cache so polling can't flip back to gate state
      // (gate 3 completes the audit; gates 1/2 start the next phase).
      const next =
        gateInfo.gate === 3 ? "COMPLETED" : `RUNNING_PHASE_${gateInfo.gate + 1}`;
      qc.setQueryData(["session", session.session_id], (old: SessionDetail | undefined) =>
        old ? { ...old, status: next, needs_input: false } : old
      );
      refresh();
    },
    onError: (error) => reportFailure(`Gate ${gateInfo.gate} approval`, error),
  });

  const returnMutation = useMutation({
    mutationKey: [draftKey, "return"],
    mutationFn: () =>
      api.sessions.returnForRework(
        session.session_id,
        reworkPhase,
        name.trim(),
        notes.trim(),
        gateInfo.gate
      ),
    onSuccess: () => {
      clearDrafts(draftKey);
      qc.setQueryData(["session", session.session_id], (old: SessionDetail | undefined) =>
        old
          ? {
              ...old,
              status: `RUNNING_PHASE_${reworkPhase}`,
              phase: reworkPhase,
              needs_input: false,
              final_report: toFieldwork ? null : old.final_report,
            }
          : old
      );
      refresh();
    },
    onError: (error) => reportFailure(`Gate ${gateInfo.gate} return for rework`, error),
  });

  // From the shared cache: also true for an action sent before the reviewer
  // left this audit and came back.
  const approving = useIsMutating({ mutationKey: [draftKey, "approve"] }) > 0;
  const busy = useIsMutating({ mutationKey: [draftKey] }) > 0;

  // Don't render gate if an action was already sent this session
  if (!gateInfo || approveMutation.isSuccess || returnMutation.isSuccess) return null;

  if (busy) {
    return (
      <div className="flex items-center gap-2 rounded-xl border border-amber-700/40 bg-amber-900/10 px-5 py-4">
        <Loader2 size={14} className="animate-spin text-amber-400" />
        <span className="text-sm text-amber-300">
          {approving ? "Submitting approval..." : "Returning for rework..."}
        </span>
      </div>
    );
  }

  const error = approveMutation.error ?? returnMutation.error;

  return (
    <div className="rounded-xl border border-amber-700/40 bg-amber-900/10 p-5">
      <div className="mb-3 flex items-center gap-2">
        <CheckCircle size={16} className="text-amber-400" />
        <h3 className="text-sm font-semibold text-amber-300">{gateInfo.title}</h3>
      </div>

      <p className="mb-2 text-xs text-[var(--color-text-secondary)]">
        {session.current_human_dossier || gateInfo.desc}
      </p>
      <p className="mb-4 text-[11px] italic text-amber-200/80">{gateNote}</p>

      {missing && missing.length > 0 && (
        <div className="mb-4 rounded-lg border border-sky-700/40 bg-sky-900/10 p-3">
          <p className="mb-1.5 flex items-center gap-1.5 text-xs font-medium text-sky-300">
            <ClipboardList size={13} />
            {missing.length} decision{missing.length === 1 ? "" : "s"} still needed before this
            gate can be approved
          </p>
          <MissingDecisionsList items={missing} />
        </div>
      )}

      <label
        htmlFor={nameId}
        className="mb-1 block text-[11px] font-medium text-[var(--color-text-secondary)]"
      >
        {selfReview
          ? "Approver name / ID — may be the preparer in self-review mode (and, at Gate 3, the Gate 2 approver)"
          : "Approver name / ID — a different person from the preparer (and, at Gate 3, from the Gate 2 approver)"}
      </label>
      <div className="mb-2 flex gap-2">
        <input
          id={nameId}
          type="text"
          value={name}
          onChange={(e) => setName(e.target.value)}
          placeholder="Your name / ID"
          className="flex-1 rounded-lg border border-[var(--color-border)] bg-[var(--color-bg-base)] px-3 py-2 text-sm text-[var(--color-text-primary)] placeholder-[var(--color-text-muted)] outline-none focus:border-amber-500"
        />
        <input
          type="password"
          value={token}
          onChange={(e) => setToken(e.target.value)}
          placeholder="Reviewer token (optional)"
          aria-label="Reviewer token (optional)"
          autoComplete="off"
          className="flex-1 rounded-lg border border-[var(--color-border)] bg-[var(--color-bg-base)] px-3 py-2 text-sm text-[var(--color-text-primary)] placeholder-[var(--color-text-muted)] outline-none focus:border-amber-500"
        />
      </div>
      <div className="flex gap-2">
        <button
          onClick={() => {
            returnMutation.reset(); // its error would hide a new one
            approveMutation.mutate();
          }}
          disabled={!name.trim()}
          className="rounded-lg bg-amber-700 px-4 py-2 text-sm font-medium text-white hover:bg-amber-800 disabled:opacity-50"
        >
          Approve & Proceed
        </button>
        {!showReturn && (
          <button
            onClick={() => setShowReturn(true)}
            className="flex items-center gap-1.5 rounded-lg border border-[var(--color-border)] px-4 py-2 text-sm text-[var(--color-text-secondary)] hover:border-red-500 hover:text-red-400"
          >
            <Undo2 size={14} />
            Return for rework
          </button>
        )}
      </div>

      {showReturn && (
        <div className="mt-4 rounded-lg border border-red-700/40 bg-red-900/10 p-3">
          {gateInfo.gate === 3 && (
            <label className="mb-3 block text-xs font-medium text-red-300">
              What needs rework?
              <select
                value={reworkPhase}
                onChange={(e) => setReworkPhase(Number(e.target.value))}
                className="mt-1 w-full rounded-lg border border-[var(--color-border)] bg-[var(--color-bg-base)] px-2 py-1.5 text-xs text-[var(--color-text-primary)]"
              >
                <option value={3}>The report</option>
                <option value={2}>Fieldwork</option>
              </select>
            </label>
          )}
          {toFieldwork && (
            <p className="mb-3 text-xs text-amber-300">
              The report draft is dropped and Gate 2 must be approved again on the
              new working papers. Decisions on papers or a report that changed,
              including management responses, must be entered again.
            </p>
          )}
          <label className="mb-1 block text-xs font-medium text-red-300">
            Reviewer notes (required) — fed back to the phase as rework feedback
          </label>
          <textarea
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
            rows={3}
            placeholder="What must change before this can be approved?"
            className="w-full resize-none rounded-lg border border-[var(--color-border)] bg-[var(--color-bg-base)] px-3 py-2 text-sm text-[var(--color-text-primary)] placeholder-[var(--color-text-muted)] outline-none focus:border-red-500"
          />
          <div className="mt-2 flex gap-2">
            <button
              onClick={() => {
                approveMutation.reset(); // its error would hide a new one
                returnMutation.mutate();
              }}
              disabled={!name.trim() || !notes.trim()}
              className="rounded-lg bg-red-700 px-4 py-2 text-sm font-medium text-white hover:bg-red-600 disabled:opacity-50"
            >
              {toFieldwork ? "Send back to fieldwork" : "Return for rework"}
            </button>
            <button
              onClick={() => clearDrafts(draftKey)}
              className="rounded-lg px-3 py-2 text-sm text-[var(--color-text-secondary)] hover:bg-[var(--color-bg-elevated)]"
            >
              Cancel
            </button>
          </div>
        </div>
      )}

      {error && error instanceof ApiError && error.missingDecisions?.length ? (
        <div role="alert" className="mt-2 rounded-lg border border-red-700/40 bg-red-900/10 p-3">
          <p className="text-xs text-red-400">{describeError(error)}</p>
          <MissingDecisionsList items={error.missingDecisions} className="mt-1.5" />
        </div>
      ) : (
        error && (
          <p role="alert" className="mt-2 text-xs text-red-400">
            {describeError(error)}
          </p>
        )
      )}
    </div>
  );
}

function MissingDecisionsList({
  items,
  className,
}: {
  items: MissingDecision[];
  className?: string;
}) {
  return (
    <ul className={className ? `space-y-1 ${className}` : "space-y-1"}>
      {items.map((m) => (
        <li key={`${m.subject_type}-${m.subject_id}`} className="text-[11px]">
          <a
            href={`#${anchorId(m)}`}
            onClick={(e) => {
              e.preventDefault();
              document
                .getElementById(anchorId(m))
                ?.scrollIntoView({ behavior: "smooth", block: "center" });
            }}
            className="text-sky-400 underline hover:text-sky-300"
          >
            {subjectLabel(m)}
          </a>
          <span className="text-[var(--color-text-muted)]"> — {m.reason}</span>
        </li>
      ))}
    </ul>
  );
}

/** "finding CTRL-03", "deficiency DEF-01"; the engagement is its own subject. */
function subjectLabel(m: { subject_type: string; subject_id: string }): string {
  return m.subject_type === m.subject_id ? m.subject_type : `${m.subject_type} ${m.subject_id}`;
}

/** Matches the element ids the finding, deficiency and engagement panels set. */
function anchorId(m: { subject_type: string; subject_id: string }): string {
  return m.subject_type === m.subject_id
    ? `decision-${m.subject_type}`
    : `decision-${m.subject_type}-${m.subject_id}`;
}
