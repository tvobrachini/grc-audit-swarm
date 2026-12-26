import type { SessionDetail } from "@/api/client";
import { selfReviewDisclosure } from "@/api/selfReview";
import { leavesUntested } from "@/api/status";
import { CheckCircle, FileText } from "lucide-react";
import { clsx } from "clsx";
import { ApprovalGate } from "./ApprovalGate";
import { AuditTrailPane } from "@/components/inspector/AuditTrailPane";
import { DeficiencyDecisions } from "./decisions/DeficiencyDecisions";
import { FindingDecisions } from "./decisions/FindingDecisions";
import { EngagementConclusion } from "./decisions/EngagementConclusion";
import { NoWorkingPaper } from "./decisions/NoWorkingPaper";
import { WeakEvidence } from "./WeakEvidence";

interface Props {
  session: SessionDetail;
  /** Shows a finding on the fieldwork board. Without it (a rejected draft,
   * where the board is not on offer) there is no weak evidence summary. */
  onOpenFinding?: (controlId: string) => void;
}

interface DeficiencyEvaluation {
  deficiency_id: string;
  title: string;
  related_findings: string[];
  related_risks?: string[];
  compensating_controls: string;
  likelihood: string;
  magnitude: string;
  classification: string;
  rationale: string;
}

function text(value: unknown): string | null {
  return typeof value === "string" && value.trim() ? value : null;
}

const CLASSIFICATION_COLOR: Record<string, string> = {
  "Material Weakness": "text-red-400 bg-red-900/20 border-red-700/40",
  "Significant Deficiency": "text-orange-400 bg-orange-900/20 border-orange-700/40",
  "Control Deficiency": "text-amber-400 bg-amber-900/20 border-amber-700/40",
  High: "text-red-400 bg-red-900/20 border-red-700/40",
  Medium: "text-amber-400 bg-amber-900/20 border-amber-700/40",
  Low: "text-green-400 bg-green-900/20 border-green-700/40",
  "Not a deficiency": "text-green-400 bg-green-900/20 border-green-700/40",
};

function DeficiencyCard({
  evaluation,
  session,
}: {
  evaluation: DeficiencyEvaluation;
  session: SessionDetail;
}) {
  const view = session.effective?.deficiencies.find(
    (d) => d.deficiency_id === evaluation.deficiency_id
  );
  const ofRecord = view?.effective ?? evaluation;
  const classified = view?.classification_source === "reviewer";
  const cls =
    CLASSIFICATION_COLOR[ofRecord.classification] ??
    "text-[var(--color-text-muted)] bg-[var(--color-bg-elevated)] border-[var(--color-border)]";
  return (
    <div
      id={`decision-deficiency-${evaluation.deficiency_id}`}
      className="rounded-lg border border-[var(--color-border)] bg-[var(--color-bg-base)] p-3 space-y-2"
    >
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-mono text-[11px] text-violet-400">
          {evaluation.deficiency_id}
        </span>
        <span className="text-xs font-medium text-[var(--color-text-primary)]">
          {evaluation.title}
        </span>
        <span className="ml-auto flex items-center gap-2">
          {!classified && (
            <span className="text-[11px] italic text-[var(--color-text-muted)]">AI draft</span>
          )}
          <span className={clsx("rounded border px-2 py-0.5 text-[11px] font-semibold", cls)}>
            {ofRecord.classification}
          </span>
        </span>
      </div>
      <div className="flex flex-wrap gap-3 text-[11px] text-[var(--color-text-secondary)]">
        <span>
          <span className="text-[var(--color-text-muted)]">Likelihood: </span>
          {ofRecord.likelihood}
        </span>
        <span>
          <span className="text-[var(--color-text-muted)]">Magnitude: </span>
          {ofRecord.magnitude}
        </span>
        {evaluation.related_findings.length > 0 && (
          <span>
            <span className="text-[var(--color-text-muted)]">Related findings: </span>
            {evaluation.related_findings.join(", ")}
          </span>
        )}
      </div>
      <p className="text-[11px] text-[var(--color-text-secondary)]">
        <span className="text-[var(--color-text-muted)]">Compensating controls: </span>
        {evaluation.compensating_controls}
      </p>
      <p className="text-[11px] italic text-[var(--color-text-secondary)]">
        <span className="text-[var(--color-text-muted)]">AI draft rationale: </span>
        {evaluation.rationale}
      </p>
      <DeficiencyDecisions session={session} deficiencyId={evaluation.deficiency_id} />
    </div>
  );
}

export function ReportView({ session, onOpenFinding }: Props) {
  const report = session.final_report;
  const completed = session.status === "COMPLETED";
  const summary = text(report?.executive_summary);
  const detail = text(report?.detailed_report);
  const deficiencyScale = text(report?.deficiency_scale);
  const evaluations = (report?.deficiency_evaluations ?? []) as DeficiencyEvaluation[];

  return (
    // The column scrolls as a whole and nothing in it shrinks: an overflow-auto
    // flex item here used to collapse to zero height once the approval trail
    // and gate panel outgrew a laptop-height viewport.
    <div className="flex h-full flex-col gap-4 overflow-y-auto">
      <div className="flex shrink-0 items-center gap-2">
        {completed ? (
          <CheckCircle size={16} className="text-green-400" />
        ) : (
          <FileText size={16} className="text-amber-400" />
        )}
        <h3
          className={`text-sm font-semibold ${completed ? "text-green-300" : "text-amber-300"}`}
        >
          {completed
            ? "Audit Complete"
            : session.status === "WAITING_HUMAN_GATE_3"
              ? "Final report — awaiting Gate 3 approval"
              : "Final report draft"}
        </h3>
      </div>

      {session.self_review && (
        <section
          role="note"
          aria-label="Self-review disclosure"
          className="shrink-0 rounded-lg border border-amber-700/40 bg-amber-900/10 p-3"
        >
          <p className="text-[11px] font-semibold text-amber-300">
            Self-Review Disclosure (IIA 15.1)
          </p>
          <p className="mt-1 whitespace-pre-wrap break-words text-[11px] text-[var(--color-text-secondary)]">
            {selfReviewDisclosure(session.self_review_reason ?? "")}
          </p>
        </section>
      )}

      {onOpenFinding && <WeakEvidence session={session} onOpenFinding={onOpenFinding} />}

      <div className="shrink-0 rounded-lg border border-[var(--color-border)] bg-[var(--color-bg-base)]">
        {report ? (
          <div className="space-y-4 p-4">
            <section>
              <p className="mb-1 text-[11px] font-semibold text-[var(--color-text-muted)]">
                Executive Summary
              </p>
              <p className="whitespace-pre-wrap break-words text-xs text-[var(--color-text-secondary)]">
                {summary ?? "No summary provided."}
              </p>
            </section>
            {detail && (
              <section>
                <p className="mb-1 text-[11px] font-semibold text-[var(--color-text-muted)]">
                  Detailed Report
                </p>
                <p className="whitespace-pre-wrap break-words text-xs text-[var(--color-text-secondary)]">
                  {detail}
                </p>
              </section>
            )}
            {evaluations.length > 0 && (
              <section className="space-y-2">
                <p className="mb-1 text-[11px] font-semibold text-[var(--color-text-muted)]">
                  Deficiency evaluation{completed ? "" : " (draft for Gate 3)"}
                </p>
                <p className="mb-2 text-[11px] italic text-[var(--color-text-muted)]">
                  {deficiencyScale ? `Scale: ${deficiencyScale}. ` : ""}
                  The aggregation and rationale are the reporting crew's draft.
                  Classification, likelihood and magnitude are the conclusion
                  of record: the reviewer's classification once recorded, the
                  AI draft until then.
                </p>
                <div className="space-y-2">
                  {evaluations.map((e) => (
                    <DeficiencyCard key={e.deficiency_id} evaluation={e} session={session} />
                  ))}
                </div>
              </section>
            )}
            <ScopeLimitations session={session} />
            <EngagementConclusion session={session} />
          </div>
        ) : (
          <div className="flex items-center justify-center p-8 text-sm text-[var(--color-text-muted)]">
            Report not available
          </div>
        )}
      </div>

      {session.approval_trail.length > 0 && (
        <div
          role="region"
          aria-label="Approval trail"
          tabIndex={0}
          className="max-h-64 shrink-0 overflow-y-auto rounded-lg border border-[var(--color-border)] bg-[var(--color-bg-elevated)] p-3"
        >
          <p className="mb-2 text-[11px] font-medium text-[var(--color-text-muted)]">
            Approval Trail
          </p>
          <AuditTrailPane session={session} />
        </div>
      )}

      <ApprovalGate session={session} />
    </div>
  );
}

/** Controls not tested, or tested for design or operation only, where Gate 3
 * asks for a scope limitation decision (always for a key control). Shown here as well as on the findings board,
 * next to the report that has to state them. */
function ScopeLimitations({ session }: { session: SessionDetail }) {
  const untested = (session.effective?.findings ?? []).filter((f) =>
    leavesUntested(f.effective)
  );
  if (untested.length === 0) return null;
  return (
    <div className="space-y-2">
      <p className="text-[11px] font-semibold text-[var(--color-text-muted)]">
        Controls not tested, or tested for design or operation only — scope limitations
      </p>
      {untested.map((f) => (
        <div key={f.control_id} id={`decision-finding-${f.control_id}`} className="space-y-1">
          <div className="flex items-center gap-2">
            <p className="font-mono text-[11px] text-violet-400">{f.control_id}</p>
            {f.has_working_paper === false && <NoWorkingPaper />}
          </div>
          <FindingDecisions session={session} controlId={f.control_id} />
        </div>
      ))}
    </div>
  );
}
