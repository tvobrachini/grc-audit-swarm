import { useCallback, useId, useRef, useState } from "react";
import { useIsMutating, useMutation, useQueryClient } from "@tanstack/react-query";
import { X } from "lucide-react";
import { api, describeError } from "@/api/client";
import {
  MAX_SELF_REVIEW_REASON,
  selfReviewReasonProblem,
} from "@/api/selfReview";
import { auditPeriodProblem } from "@/api/auditScope";
import { useAppConfig } from "@/hooks/useAppConfig";
import { useDialogFocus } from "@/hooks/useDialogFocus";
import { useReviewerIdentity } from "@/hooks/useReviewerIdentity";
import { useScopeLimits } from "@/hooks/useScopeLimits";
import { useDraft, useReportFailure, useUnsavedWork } from "@/hooks/unsavedWork";
import { ScopeLimitsFields } from "./ScopeLimitsFields";

interface Props {
  onClose: () => void;
  onCreated: (sessionId: string) => void;
}

// Mirrors src/api/models.py DEFAULT_FRAMEWORKS: control frameworks the RACM
// maps to. Auditing standards (e.g. IIA, PCAOB) govern the auditor, not the
// entity's controls, so they are offered separately, not as defaults here.
const DEFAULT_FRAMEWORKS = ["COSO 2013", "NIST SP 800-53", "CIS Controls"];
const SELECTABLE_FRAMEWORKS = [
  "COSO 2013",
  "NIST SP 800-53",
  "CIS Controls",
  "ISO 27001",
  "SOC 2",
];
// Mirrors the API limit (src/api/scope_document.py); the server enforces it.
const MAX_DOCUMENT_BYTES = 5 * 1024 * 1024;
// Mirrors CreateSessionRequest.prepared_by (src/api/models.py).
const MAX_PREPARED_BY = 200;
// The form is kept as a draft, so closing it during a launch that then fails
// loses nothing.
const DRAFT_KEY = "new-audit/";

export function NewAuditModal({ onClose, onCreated }: Props) {
  const qc = useQueryClient();
  const { drafts, clearDrafts, addFailure } = useUnsavedWork();
  const [theme, setTheme] = useDraft(`${DRAFT_KEY}theme`, "");
  const [context, setContext] = useDraft(`${DRAFT_KEY}context`, "");
  const [auditPeriod, setAuditPeriod] = useDraft(`${DRAFT_KEY}auditPeriod`, "");
  const auditPeriodId = useId();
  const periodProblem = auditPeriodProblem(auditPeriod);
  const [preparedBy, setPreparedBy] = useDraft(`${DRAFT_KEY}preparedBy`, "");
  const [selfReview, setSelfReview] = useDraft(`${DRAFT_KEY}selfReview`, false);
  const [selfReviewReason, setSelfReviewReason] = useDraft(
    `${DRAFT_KEY}selfReviewReason`,
    ""
  );
  const selfReviewId = useId();
  const selfReviewReasonId = useId();
  const selfReviewErrorId = useId();
  const scopeConfirmId = useId();
  const { data: config, isPending: configPending, isError: configError } = useAppConfig();
  const scopeConfirmationRequired =
    configError || config?.scope_confirmation_required === true;
  // About the text in the form, so it ends with it: ticked in this dialog, and
  // not yet cleared with the drafts by a launch that succeeded.
  const [ticked, setTicked] = useState(false);
  const [tickCounts, setTickCounts] = useDraft(`${DRAFT_KEY}scopeConfirmed`, false);
  const scopeConfirmed = ticked && tickCounts;
  const scopeConfirmationMissing = scopeConfirmationRequired && !scopeConfirmed;
  const selfReviewProblem = selfReview ? selfReviewReasonProblem(selfReviewReason) : null;
  const reportFailure = useReportFailure({ name: theme }, "Open + New to try again.");
  const { token, setToken } = useReviewerIdentity();
  const [reviewerToken, setReviewerTokenInput] = useState(token);
  const [frameworks, setFrameworks] = useDraft(`${DRAFT_KEY}frameworks`, DEFAULT_FRAMEWORKS);
  const [scopeFile, setScopeFile] = useDraft<File | null>(`${DRAFT_KEY}scopeFile`, null);
  // The file input cannot show a file chosen before the dialog was reopened.
  const [reopenedWith] = useState(scopeFile);
  const dialogRef = useRef<HTMLDivElement>(null);
  const themeRef = useRef<HTMLInputElement>(null);
  const documentTooLarge = scopeFile !== null && scopeFile.size > MAX_DOCUMENT_BYTES;

  const launching = useIsMutating({ mutationKey: [DRAFT_KEY] }) > 0;
  const limits = useScopeLimits(DRAFT_KEY, config, launching);
  // Not a mutation variable: those stay in the mutation cache.
  const accountIdToSend = useRef("");

  const mutation = useMutation({
    mutationKey: [DRAFT_KEY],
    onMutate: (): Record<string, unknown> =>
      accountIdToSend.current ? { ...drafts, [limits.accountIdEnteredKey]: true } : drafts,
    mutationFn: () => {
      const accountId = accountIdToSend.current;
      accountIdToSend.current = "";
      setToken(reviewerToken.trim());
      const body = {
        theme,
        business_context: context,
        frameworks,
        prepared_by: preparedBy.trim(),
        ...(selfReview
          ? { self_review: true, self_review_reason: selfReviewReason.trim() }
          : {}),
        ...(scopeConfirmationRequired
          ? { scope_no_client_data_confirmed: scopeConfirmed }
          : {}),
        ...(auditPeriod.trim() ? { audit_period: auditPeriod.trim() } : {}),
        ...limits.body,
        ...(accountId ? { expected_account_id: accountId } : {}),
      };
      return scopeFile
        ? api.sessions.createWithDocument(body, scopeFile)
        : api.sessions.create(body);
    },
    onSuccess: (session, _, submitted) => {
      // A server that does not know a field ignores it.
      const period = submitted[`${DRAFT_KEY}auditPeriod`];
      if (typeof period === "string" && period.trim() && !session.audit_period) {
        addFailure({
          auditName: theme,
          action: "Setting the audit period",
          message: "The audit was launched, but the server did not record the period.",
          hint: "If the report needs it, create the audit again.",
        });
      }
      if (submitted[limits.accountIdEnteredKey] && !session.expected_account_fingerprint) {
        addFailure({
          auditName: theme,
          action: "Setting the expected AWS account",
          message: "The audit was launched, but the server did not record the account.",
          hint:
            "Fieldwork will not check it. If the check is needed, do not approve Gate 1; " +
            "create the audit again.",
        });
      }
      qc.invalidateQueries({ queryKey: ["sessions"] });
      // With any edits made during the launch: left in the form, they would
      // invite a second audit like this one.
      clearDrafts(DRAFT_KEY);
    },
    onError: (error) => reportFailure("Launching the audit", error),
  });

  // Leaving during a launch keeps the form, in case the launch fails.
  const close = useCallback(() => {
    if (!launching) clearDrafts(DRAFT_KEY);
    onClose();
  }, [launching, clearDrafts, onClose]);

  useDialogFocus(dialogRef, close, themeRef);

  const toggleFramework = (fw: string) =>
    setFrameworks(
      frameworks.includes(fw) ? frameworks.filter((f) => f !== fw) : [...frameworks, fw]
    );

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-sm">
      <div
        ref={dialogRef}
        className="max-h-full w-full max-w-lg overflow-y-auto rounded-xl border border-[var(--color-border)] bg-[var(--color-bg-surface)] p-6 shadow-2xl"
        role="dialog"
        aria-modal="true"
        aria-label="New Audit"
      >
        <div className="mb-5 flex items-center justify-between">
          <h2 className="text-base font-semibold text-[var(--color-text-primary)]">
            New Audit
          </h2>
          <button
            onClick={close}
            aria-label="Close"
            className="rounded p-1 text-[var(--color-text-muted)] hover:bg-[var(--color-bg-elevated)] hover:text-[var(--color-text-primary)]"
          >
            <X size={16} />
          </button>
        </div>

        <div className="space-y-4">
          <div>
            <label className="mb-1 block text-xs font-medium text-[var(--color-text-secondary)]">
              Audit Theme
            </label>
            <input
              ref={themeRef}
              type="text"
              value={theme}
              onChange={(e) => setTheme(e.target.value)}
              placeholder="e.g. S3 Exposure Assessment"
              className="w-full rounded-lg border border-[var(--color-border)] bg-[var(--color-bg-elevated)] px-3 py-2 text-sm text-[var(--color-text-primary)] placeholder-[var(--color-text-muted)] outline-none focus:border-violet-500"
            />
          </div>

          <div>
            <label className="mb-1 block text-xs font-medium text-[var(--color-text-secondary)]">
              Business Context
            </label>
            <textarea
              value={context}
              onChange={(e) => setContext(e.target.value)}
              rows={4}
              placeholder="Describe the environment, scope, and risk areas..."
              className="w-full resize-none rounded-lg border border-[var(--color-border)] bg-[var(--color-bg-elevated)] px-3 py-2 text-sm text-[var(--color-text-primary)] placeholder-[var(--color-text-muted)] outline-none focus:border-violet-500"
            />
          </div>

          <div>
            <label
              htmlFor={auditPeriodId}
              className="mb-1 block text-xs font-medium text-[var(--color-text-secondary)]"
            >
              Audit period (optional)
            </label>
            <input
              id={auditPeriodId}
              type="text"
              value={auditPeriod}
              onChange={(e) => setAuditPeriod(e.target.value)}
              aria-invalid={periodProblem ? true : undefined}
              aria-describedby={`${auditPeriodId}-help`}
              placeholder="e.g. 1 Jan 2026 to 31 Dec 2026"
              className="w-full rounded-lg border border-[var(--color-border)] bg-[var(--color-bg-elevated)] px-3 py-2 text-sm text-[var(--color-text-primary)] placeholder-[var(--color-text-muted)] outline-none focus:border-violet-500"
            />
            <div id={`${auditPeriodId}-help`}>
              {periodProblem && (
                <p role="alert" className="mt-1 text-[11px] text-red-400">
                  {periodProblem}
                </p>
              )}
              <p className="mt-1 text-[11px] text-[var(--color-text-muted)]">
                Shown in the report, as written here. It cannot be changed later; empty
                shows as &quot;Not recorded&quot;.
              </p>
            </div>
          </div>

          <div>
            <label className="mb-1 block text-xs font-medium text-[var(--color-text-secondary)]">
              Prepared by
            </label>
            <input
              type="text"
              value={preparedBy}
              onChange={(e) => setPreparedBy(e.target.value)}
              maxLength={MAX_PREPARED_BY}
              placeholder="e.g. J. Rivera, IT Auditor"
              className="w-full rounded-lg border border-[var(--color-border)] bg-[var(--color-bg-elevated)] px-3 py-2 text-sm text-[var(--color-text-primary)] placeholder-[var(--color-text-muted)] outline-none focus:border-violet-500"
            />
            <p className="mt-1 text-[11px] text-[var(--color-text-muted)]">
              {selfReview
                ? "The declared preparer of this audit. Self-review mode is on: the preparer may also approve gates, override a QA rejection, return work for rework and record reviewer decisions. Every such action is marked self-reviewed in the trail."
                : "The declared preparer of this audit. Segregation of duties: the preparer cannot approve gates, override a QA rejection, or return work for rework on this audit — a different reviewer must act at each gate."}
            </p>
          </div>

          <div className="rounded-lg border border-[var(--color-border)] bg-[var(--color-bg-base)] p-3">
            <div className="flex items-start gap-2">
              <input
                id={selfReviewId}
                type="checkbox"
                checked={selfReview}
                onChange={(e) => setSelfReview(e.target.checked)}
                className="mt-0.5 accent-violet-600"
              />
              <div>
                <label
                  htmlFor={selfReviewId}
                  className="block text-xs font-medium text-[var(--color-text-primary)]"
                >
                  Self-review mode
                </label>
                <p className="mt-1 text-[11px] text-[var(--color-text-muted)]">
                  Off by default (two-person rule). When on, the preparer may
                  also act as reviewer and approver for this audit; the choice
                  cannot be changed later. Actions taken by the preparer are
                  recorded as self-reviewed and reports carry the IIA 15.1
                  disclosure.
                </p>
              </div>
            </div>
            {selfReview && (
              <div className="mt-3">
                <label
                  htmlFor={selfReviewReasonId}
                  className="mb-1 block text-xs font-medium text-[var(--color-text-secondary)]"
                >
                  Reason for self-review (required)
                </label>
                <textarea
                  id={selfReviewReasonId}
                  value={selfReviewReason}
                  onChange={(e) => setSelfReviewReason(e.target.value)}
                  rows={3}
                  maxLength={MAX_SELF_REVIEW_REASON}
                  aria-invalid={selfReviewProblem ? true : undefined}
                  aria-describedby={selfReviewProblem ? selfReviewErrorId : undefined}
                  placeholder="e.g. Sole practitioner; no other qualified reviewer is available."
                  className="w-full resize-none rounded-lg border border-[var(--color-border)] bg-[var(--color-bg-elevated)] px-3 py-2 text-sm text-[var(--color-text-primary)] placeholder-[var(--color-text-muted)] outline-none focus:border-violet-500"
                />
                {selfReviewProblem ? (
                  <p
                    id={selfReviewErrorId}
                    role="alert"
                    className="mt-1 text-[11px] text-red-400"
                  >
                    {selfReviewProblem}
                  </p>
                ) : (
                  <p className="mt-1 text-[11px] text-[var(--color-text-muted)]">
                    Kept on the audit trail and shown in the report&apos;s IIA
                    15.1 self-review disclosure.
                  </p>
                )}
              </div>
            )}
          </div>

          <div>
            <label className="mb-1 block text-xs font-medium text-[var(--color-text-secondary)]">
              Reviewer token (optional)
            </label>
            <input
              type="password"
              value={reviewerToken}
              onChange={(e) => setReviewerTokenInput(e.target.value)}
              autoComplete="off"
              placeholder="Only if this server issues personal reviewer tokens"
              className="w-full rounded-lg border border-[var(--color-border)] bg-[var(--color-bg-elevated)] px-3 py-2 text-sm text-[var(--color-text-primary)] placeholder-[var(--color-text-muted)] outline-none focus:border-violet-500"
            />
            <p className="mt-1 text-[11px] text-[var(--color-text-muted)]">
              When the server has per-reviewer tokens, the preparer is taken
              from the token rather than the typed name. Kept for this tab only.
            </p>
          </div>

          <div>
            <label className="mb-1 block text-xs font-medium text-[var(--color-text-secondary)]">
              Scope document (optional — PDF, .txt or .md, max 5 MB)
            </label>
            <input
              type="file"
              accept=".pdf,.txt,.md,application/pdf,text/plain,text/markdown"
              onChange={(e) => setScopeFile(e.target.files?.[0] ?? null)}
              className="block w-full text-xs text-[var(--color-text-secondary)] file:mr-3 file:rounded file:border-0 file:bg-[var(--color-bg-elevated)] file:px-2.5 file:py-1 file:text-xs file:text-[var(--color-text-primary)]"
            />
            {scopeFile && scopeFile === reopenedWith && (
              <p className="mt-1 text-[11px] text-[var(--color-text-secondary)]">
                Still attached: {scopeFile.name}{" "}
                <button
                  type="button"
                  onClick={() => setScopeFile(null)}
                  className="text-violet-400 hover:underline"
                >
                  Remove
                </button>
              </p>
            )}
            <p className="mt-1 text-[11px] text-[var(--color-text-muted)]">
              Its text is added to the business context, marked as untrusted
              user-supplied content.
            </p>
            {documentTooLarge && (
              <p role="alert" className="mt-1 text-[11px] text-red-400">
                The document is larger than 5 MB.
              </p>
            )}
          </div>

          <div>
            <label className="mb-2 block text-xs font-medium text-[var(--color-text-secondary)]">
              Control frameworks
            </label>
            <div className="flex flex-wrap gap-2">
              {SELECTABLE_FRAMEWORKS.map((fw) => (
                <button
                  key={fw}
                  type="button"
                  onClick={() => toggleFramework(fw)}
                  className={`rounded px-2.5 py-1 text-xs font-medium transition-colors ${
                    frameworks.includes(fw)
                      ? "bg-violet-700 text-white"
                      : "border border-[var(--color-border)] text-[var(--color-text-muted)] hover:border-violet-500 hover:text-violet-400"
                  }`}
                >
                  {fw}
                </button>
              ))}
            </div>
          </div>

          <ScopeLimitsFields limits={limits} config={config} />

          {scopeConfirmationRequired && (
            <div className="rounded-lg border border-[var(--color-border)] bg-[var(--color-bg-base)] p-3">
              <div className="flex items-start gap-2">
                <input
                  id={scopeConfirmId}
                  type="checkbox"
                  required
                  checked={scopeConfirmed}
                  onChange={(e) => {
                    setTicked(e.target.checked);
                    setTickCounts(e.target.checked);
                  }}
                  className="mt-0.5 accent-violet-600"
                />
                <div>
                  <label
                    htmlFor={scopeConfirmId}
                    className="block text-xs font-medium text-[var(--color-text-primary)]"
                  >
                    I confirm the scope text and uploaded document contain no
                    unmasked client data
                  </label>
                  <p className="mt-1 text-[11px] text-[var(--color-text-muted)]">
                    {configError
                      ? "Required because runtime configuration could not be loaded; scope text and uploaded documents may be sent to the Planning model."
                      : "Required because demo mode and client-evidence sharing are off: scope text and uploaded documents are sent to the Planning model."}
                  </p>
                </div>
              </div>
            </div>
          )}
        </div>

        <div className="mt-6 flex justify-end gap-2">
          <button
            onClick={close}
            className="rounded-lg px-4 py-2 text-sm text-[var(--color-text-secondary)] hover:bg-[var(--color-bg-elevated)]"
          >
            Cancel
          </button>
          <button
            onClick={() => {
              if (configPending || scopeConfirmationMissing) return;
              accountIdToSend.current = limits.takeAccountId();
              // Only while the dialog is still open: do not pull a reviewer who
              // left it away from what they are reading.
              mutation.mutate(undefined, {
                onSuccess: (session) => {
                  onCreated(session.session_id);
                  onClose();
                },
              });
            }}
            disabled={
              !theme.trim() ||
              (!context.trim() && !scopeFile) ||
              !preparedBy.trim() ||
              selfReviewProblem !== null ||
              configPending ||
              scopeConfirmationMissing ||
              periodProblem !== null ||
              limits.blocked ||
              documentTooLarge ||
              launching
            }
            className="rounded-lg bg-violet-600 px-4 py-2 text-sm font-medium text-white hover:bg-violet-500 disabled:opacity-50"
          >
            {launching ? "Launching..." : "Launch Audit"}
          </button>
        </div>

        {mutation.isError && (
          <p role="alert" className="mt-3 text-xs text-red-400">
            {describeError(mutation.error)}
          </p>
        )}
      </div>
    </div>
  );
}
