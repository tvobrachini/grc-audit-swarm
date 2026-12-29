import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { ChevronDown, ChevronRight, Quote } from "lucide-react";
import { clsx } from "clsx";
import { api, type FindingView, type SessionDetail } from "@/api/client";
import { resultText } from "@/api/status";
import { findingCardKey, useDraft } from "@/hooks/unsavedWork";
import { approvalNote } from "@/api/status";
import { ApprovalGate } from "./ApprovalGate";
import { OpenEvidenceRecord } from "./EvidenceRecord";
import { FindingDecisions } from "./decisions/FindingDecisions";
import { NoWorkingPaper } from "./decisions/NoWorkingPaper";

interface AuditFinding {
  control_id: string;
  vault_id_reference: string;
  exact_quote_from_evidence: string;
  test_conclusion: string;
  tod_conclusion?: string;
  toe_conclusion?: string;
  toe_basis?: string | null;
  items_tested?: number | null;
  exceptions_noted?: number | null;
  result?: string | null;
  preliminary_deficiency?: boolean | null;
  /** Old sessions, migrated from a single free-text severity field. */
  legacy_severity?: string | null;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function asText(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined;
}

/** Normalise one stored finding so damaged fields cannot crash rendering.
 * Marks a field as damaged when it is present with the wrong type (a null
 * optional field is treated as absent). */
function parseFinding(
  value: unknown
): { finding: AuditFinding; damaged: boolean } | null {
  if (!isRecord(value) || typeof value.control_id !== "string") return null;
  let damaged = false;
  const text = (raw: unknown): string | undefined => {
    if (raw === undefined || raw === null) return undefined;
    if (typeof raw === "string") return raw;
    damaged = true;
    return undefined;
  };
  const number = (raw: unknown): number | undefined => {
    if (raw === undefined || raw === null) return undefined;
    if (typeof raw === "number" && Number.isFinite(raw)) return raw;
    damaged = true;
    return undefined;
  };
  const bool = (raw: unknown): boolean | undefined => {
    if (raw === undefined || raw === null) return undefined;
    if (typeof raw === "boolean") return raw;
    damaged = true;
    return undefined;
  };
  return {
    finding: {
      control_id: value.control_id,
      vault_id_reference: text(value.vault_id_reference) ?? "",
      exact_quote_from_evidence: text(value.exact_quote_from_evidence) ?? "",
      test_conclusion: text(value.test_conclusion) ?? "",
      tod_conclusion: text(value.tod_conclusion),
      toe_conclusion: text(value.toe_conclusion),
      toe_basis: text(value.toe_basis) ?? null,
      items_tested: number(value.items_tested) ?? null,
      exceptions_noted: number(value.exceptions_noted) ?? null,
      result: text(value.result) ?? null,
      preliminary_deficiency: bool(value.preliminary_deficiency) ?? null,
      legacy_severity: text(value.legacy_severity) ?? null,
    },
    damaged,
  };
}

function readWorkingPapers(raw: unknown): {
  theme?: string;
  findings: AuditFinding[];
  unreadable: boolean;
  droppedEntries: boolean;
  damagedFields: boolean;
} {
  if (raw === null || raw === undefined) {
    return {
      findings: [],
      unreadable: false,
      droppedEntries: false,
      damagedFields: false,
    };
  }
  if (!isRecord(raw) || !Array.isArray(raw.findings)) {
    return {
      theme: isRecord(raw) ? asText(raw.theme) : undefined,
      findings: [],
      unreadable: true,
      droppedEntries: false,
      damagedFields: false,
    };
  }
  let damagedFields = false;
  let theme: string | undefined;
  if (raw.theme !== undefined && raw.theme !== null) {
    if (typeof raw.theme === "string") theme = raw.theme;
    else damagedFields = true;
  }
  const findings: AuditFinding[] = [];
  let droppedEntries = false;
  for (const item of raw.findings) {
    const parsed = parseFinding(item);
    if (parsed) {
      findings.push(parsed.finding);
      if (parsed.damaged) damagedFields = true;
    } else {
      droppedEntries = true;
    }
  }
  return {
    theme,
    findings,
    unreadable: droppedEntries && findings.length === 0,
    droppedEntries,
    damagedFields,
  };
}

const RESULT_CONFIG: Record<
  string,
  { color: string; bg: string; border: string; dot: string }
> = {
  "No exception": {
    color: "text-green-400",
    bg: "bg-green-900/10",
    border: "border-green-800/40",
    dot: "bg-green-500",
  },
  Exception: {
    color: "text-red-400",
    bg: "bg-red-900/10",
    border: "border-red-700/40",
    dot: "bg-red-500",
  },
  "Not tested": {
    color: "text-[var(--color-text-muted)]",
    bg: "bg-[var(--color-bg-elevated)]",
    border: "border-[var(--color-border)]",
    dot: "bg-[var(--color-text-muted)]",
  },
};

function resultConfig(s: string | null | undefined) {
  return (
    RESULT_CONFIG[s ?? ""] ?? {
      color: "text-[var(--color-text-muted)]",
      bg: "bg-[var(--color-bg-elevated)]",
      border: "border-[var(--color-border)]",
      dot: "bg-[var(--color-text-muted)]",
    }
  );
}

/** Deterministic vault check: the quote must appear verbatim in the stored,
 * digest-verified evidence record (POST /api/evidence/verify). The answer also
 * says how much of the record's collection succeeded, so it is asked for a
 * finding without a quote too, but not for one without a vault reference. */
function useVaultCheck(finding: AuditFinding, sessionId: string) {
  const { vault_id_reference: vaultId, exact_quote_from_evidence: quote } = finding;
  return useQuery({
    queryKey: ["verify", sessionId, vaultId, quote ?? ""],
    queryFn: () => api.evidence.verify(vaultId, quote ?? "", sessionId),
    enabled: !!vaultId,
    staleTime: Infinity,
  });
}

function VaultBadge({ finding, sessionId }: { finding: AuditFinding; sessionId: string }) {
  const { data, isError } = useVaultCheck(finding, sessionId);
  if (isError) {
    return (
      <span className="text-[11px] text-[var(--color-text-muted)]">
        verification unavailable
      </span>
    );
  }
  if (!data || !finding.exact_quote_from_evidence) return null;
  return data.verified ? (
    <span className="rounded bg-green-900/30 px-1.5 py-0.5 text-[11px] text-green-400">
      Quote verified in vault
    </span>
  ) : (
    <span className="rounded bg-red-900/30 px-1.5 py-0.5 text-[11px] text-red-400">
      Quote not verified
    </span>
  );
}

const COLLECTION_WARNING: Record<string, string> = {
  partial: "Partial collection: some reads failed",
  failed: "Failed collection: nothing usable was read",
};

function Field({ label, value }: { label: string; value?: string | number | null }) {
  if (value === null || value === undefined || value === "") return null;
  return (
    <div>
      <p className="mb-1 text-[11px] font-semibold text-[var(--color-text-muted)]">
        {label}
      </p>
      <p className="text-xs text-[var(--color-text-secondary)] leading-relaxed">{value}</p>
    </div>
  );
}

function FindingCard({
  finding,
  effectiveView,
  session,
}: {
  finding: AuditFinding;
  effectiveView?: FindingView;
  session: SessionDetail;
}) {
  const result = effectiveView?.effective.result ?? finding.result ?? "Not tested";
  const draftResult = effectiveView?.draft.result ?? finding.result ?? "Not tested";
  const todConclusion = effectiveView?.effective.tod_conclusion ?? finding.tod_conclusion;
  const toeConclusion = effectiveView?.effective.toe_conclusion ?? finding.toe_conclusion;
  const preliminaryDeficiency = effectiveView
    ? effectiveView.effective.preliminary_deficiency
    : !!finding.preliminary_deficiency;
  const differs = effectiveView?.differs_from_draft ?? false;
  const notTested = result === "Not tested";
  // Fixed at mount: a poll that changes the result must not collapse the card.
  const [openAtFirst] = useState(result !== "No exception");
  const [open, setOpen] = useDraft(findingCardKey(session, finding.control_id), openAtFirst);
  // Once opened, the body is hidden rather than unmounted when the card is
  // collapsed, so a half-written challenge survives.
  const [opened, setOpened] = useState(open);
  // Without a colour of its own: a result that rests on one part is not green.
  const shown = resultText(result, todConclusion, toeConclusion);
  const cfg = resultConfig(shown);
  const { data: vaultCheck, isError: uncheckable } = useVaultCheck(
    finding,
    session.session_id
  );
  const objection = result === "No exception" ? vaultCheck?.pass_objection : undefined;
  const failing = result === "No exception" ? vaultCheck?.failing_members : undefined;
  const checkFailing =
    result === "No exception" ? vaultCheck?.quoted_check_failures : undefined;
  const notCounted = result === "No exception" && vaultCheck?.failures_not_counted;
  // In the header: a "No exception" card starts collapsed.
  const warnings = [
    COLLECTION_WARNING[vaultCheck?.collection_status ?? ""],
    objection && 'Evidence does not support "No exception"',
    effectiveView?.counted_failures,
    failing && `The cited record also shows ${failing}`,
    checkFailing && `The check quoted here also has ${checkFailing} in this scan`,
    uncheckable ? "Evidence could not be checked" : undefined,
  ].filter(Boolean);

  return (
    <div
      id={`decision-finding-${finding.control_id}`}
      className={clsx("rounded-xl border overflow-hidden", cfg.border, cfg.bg)}
    >
      <button
        type="button"
        aria-expanded={open}
        onClick={() => {
          setOpen(!open);
          setOpened(true);
        }}
        className="flex w-full flex-wrap items-center gap-3 px-4 py-3 text-left"
      >
        <span className={clsx("h-2 w-2 rounded-full shrink-0", cfg.dot)} />
        <span className="font-mono text-[11px] text-violet-400 shrink-0">
          {finding.control_id}
        </span>
        {effectiveView?.has_working_paper === false && <NoWorkingPaper />}
        {warnings.map((warning) => (
          <span
            key={warning}
            className="rounded bg-amber-900/30 px-2 py-0.5 text-[11px] text-amber-400"
          >
            {warning}
          </span>
        ))}
        {notCounted && (
          <span className="text-[11px] text-[var(--color-text-muted)]">
            Failures in the record were not counted
          </span>
        )}
        <span className="flex-1" />
        {preliminaryDeficiency && (
          <span className="shrink-0 rounded bg-red-900/30 px-2 py-0.5 text-[11px] font-semibold text-red-400">
            preliminary deficiency
          </span>
        )}
        {finding.legacy_severity && (
          <span
            title="This finding predates the ToD/ToE split; the original free-text label is kept for traceability."
            className="shrink-0 rounded bg-[var(--color-bg-base)] px-2 py-0.5 text-[11px] text-[var(--color-text-muted)]"
          >
            legacy rating: {finding.legacy_severity}
          </span>
        )}
        {differs && draftResult !== result && (
          <span className="shrink-0 rounded bg-[var(--color-bg-base)] px-2 py-0.5 text-[11px] italic text-[var(--color-text-muted)]">
            AI draft: {draftResult}
          </span>
        )}
        <span
          className={clsx(
            "shrink-0 rounded px-2 py-0.5 text-[11px] font-semibold",
            cfg.color,
            "bg-black/20"
          )}
        >
          {shown}
        </span>
        {open ? (
          <ChevronDown size={12} className="text-[var(--color-text-muted)] shrink-0" />
        ) : (
          <ChevronRight size={12} className="text-[var(--color-text-muted)] shrink-0" />
        )}
      </button>

      {(open || opened) && (
        <div
          hidden={!open}
          className="border-t border-[var(--color-border)]/50 px-4 py-3 space-y-3"
        >
          <div className="grid grid-cols-2 gap-3">
            <Field
              label="Test of Design (ToD)"
              value={
                differs &&
                effectiveView &&
                effectiveView.draft.tod_conclusion !== todConclusion
                  ? `${todConclusion} (AI draft: ${effectiveView.draft.tod_conclusion})`
                  : todConclusion
              }
            />
            <Field
              label="Test of Operating Effectiveness (ToE)"
              value={
                differs &&
                effectiveView &&
                effectiveView.draft.toe_conclusion !== toeConclusion
                  ? `${toeConclusion} (AI draft: ${effectiveView.draft.toe_conclusion})`
                  : toeConclusion
              }
            />
          </div>

          {finding.toe_basis && (
            <div>
              <p className="mb-1 text-[11px] font-semibold text-[var(--color-text-muted)]">
                ToE Basis (reliance statement)
              </p>
              <p className="text-xs italic text-[var(--color-text-secondary)] leading-relaxed">
                {finding.toe_basis}
              </p>
            </div>
          )}

          <div className="flex flex-wrap gap-4">
            <Field label="Items Tested" value={finding.items_tested} />
            <Field label="Exceptions Noted" value={finding.exceptions_noted} />
          </div>

          <Field label="Test Conclusion" value={finding.test_conclusion} />

          {finding.exact_quote_from_evidence && (
            <div className="rounded-lg border border-[var(--color-border)] bg-[var(--color-bg-base)] px-3 py-2">
              <div className="mb-1.5 flex items-center gap-1.5">
                <Quote size={10} className="text-violet-400" />
                <span className="text-[11px] font-semibold text-violet-400">
                  Evidence Quote
                </span>
              </div>
              <p className="text-[11px] italic text-[var(--color-text-muted)] leading-relaxed">
                "{finding.exact_quote_from_evidence}"
              </p>
            </div>
          )}

          <FindingDecisions
            session={session}
            controlId={finding.control_id}
            onSaveError={() => setOpen(true)}
          />

          {finding.vault_id_reference ? (
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-[11px] text-[var(--color-text-muted)]">Vault ID:</span>
              <span className="font-mono text-[11px] text-violet-400">
                {finding.vault_id_reference}
              </span>
              <VaultBadge finding={finding} sessionId={session.session_id} />
              <OpenEvidenceRecord
                sessionId={session.session_id}
                vaultId={finding.vault_id_reference}
                controlId={finding.control_id}
                quote={finding.exact_quote_from_evidence ?? ""}
              />
              {objection && (
                <span className="text-[11px] text-amber-400">
                  The "No exception" {objection}.
                </span>
              )}
            </div>
          ) : (
            notTested && (
              <p className="text-[11px] text-[var(--color-text-muted)]">
                No vault reference — control was not tested.
              </p>
            )
          )}
        </div>
      )}
    </div>
  );
}

interface Props {
  session: SessionDetail;
}

const RESULT_ORDER = ["Exception", "Not tested", "No exception"];

export function FindingsBoard({ session }: Props) {
  // Papers that no longer fit the schema arrive as they were stored, or not at all.
  const {
    theme,
    findings: storedFindings,
    unreadable,
    droppedEntries,
    damagedFields,
  } = readWorkingPapers(session.working_papers);
  // A RACM control nobody wrote a working paper for is only in the effective
  // view, but still needs decisions, so it gets a card like any other.
  const findings: AuditFinding[] = [
    ...storedFindings,
    ...(session.effective?.findings ?? [])
      .filter((fv) => fv.has_working_paper === false)
      .map((fv) => ({
        control_id: fv.control_id,
        vault_id_reference: "",
        exact_quote_from_evidence: "",
        test_conclusion: "No working paper was prepared for this RACM control.",
        ...fv.draft,
      })),
  ];
  const effectiveByControl = new Map(
    (session.effective?.findings ?? []).map((fv) => [fv.control_id, fv])
  );

  const effectiveResult = (f: AuditFinding) =>
    effectiveByControl.get(f.control_id)?.effective.result ?? f.result ?? "Not tested";
  const effectiveTod = (f: AuditFinding) =>
    effectiveByControl.get(f.control_id)?.effective.tod_conclusion ?? f.tod_conclusion;
  const effectiveToe = (f: AuditFinding) =>
    effectiveByControl.get(f.control_id)?.effective.toe_conclusion ?? f.toe_conclusion;
  const effectiveDeficiency = (f: AuditFinding) => {
    const ev = effectiveByControl.get(f.control_id);
    return ev ? ev.effective.preliminary_deficiency : !!f.preliminary_deficiency;
  };

  const counts = findings.reduce(
    (acc, f) => {
      const key = resultText(effectiveResult(f), effectiveTod(f), effectiveToe(f));
      acc[key] = (acc[key] ?? 0) + 1;
      return acc;
    },
    {} as Record<string, number>
  );
  const deficiencyCount = findings.filter(effectiveDeficiency).length;
  // "No exception" says nothing about operating effectiveness, so the ToE gap
  // is shown on its own and can't hide behind a clean result.
  const toeNotTested = findings.filter((f) => effectiveToe(f) === "Not tested").length;

  return (
    // The column scrolls as a whole, as in ReportView, so the gate panel
    // cannot squeeze the findings list on a short screen.
    <div className="flex h-full flex-col gap-4 overflow-y-auto">
      <div className="flex shrink-0 items-start justify-between gap-4">
        <div>
          <h3 className="text-sm font-semibold text-[var(--color-text-primary)]">
            Working Papers — Findings
            {theme && (
              <span className="ml-2 font-normal text-[var(--color-text-muted)]">
                — {theme}
              </span>
            )}
          </h3>
          <p className="mt-0.5 text-xs text-[var(--color-text-muted)]">
            {session.phase === 3 ? approvalNote(session, 2) : session.current_human_dossier}
          </p>
        </div>

        {findings.length > 0 && (
          <div className="flex gap-3 shrink-0 text-center">
            <div>
              <p className="text-lg font-bold text-green-400">
                {counts["No exception"] ?? 0}
              </p>
              <p className="text-[11px] text-[var(--color-text-muted)]">no exception</p>
            </div>
            <div title="Controls whose operating effectiveness was not tested: the evidence covers design and implementation only, even where the result is No exception.">
              <p
                className={clsx(
                  "text-lg font-bold",
                  toeNotTested ? "text-amber-400" : "text-[var(--color-text-muted)]"
                )}
              >
                {toeNotTested}
              </p>
              <p className="text-[11px] text-[var(--color-text-muted)]">ToE not tested</p>
            </div>
            <div>
              <p
                className={clsx(
                  "text-lg font-bold",
                  deficiencyCount ? "text-red-400" : "text-[var(--color-text-muted)]"
                )}
              >
                {deficiencyCount}
              </p>
              <p className="text-[11px] text-[var(--color-text-muted)]">prelim. defic.</p>
            </div>
          </div>
        )}
      </div>

      {findings.length > 0 && (
        <div className="flex shrink-0 flex-wrap gap-2">
          {Object.entries(counts)
            .filter(([, n]) => n > 0)
            .map(([result, n]) => {
              const cfg = resultConfig(result);
              return (
                <span
                  key={result}
                  className={clsx(
                    "rounded-full px-2.5 py-1 text-[11px] font-medium",
                    cfg.color,
                    cfg.bg,
                    "border",
                    cfg.border
                  )}
                >
                  {n} × {result}
                </span>
              );
            })}
        </div>
      )}

      <div className="shrink-0 space-y-2">
        {unreadable && findings.length > 0 && (
          <p
            role="alert"
            className="rounded-lg border border-red-700/40 bg-red-900/10 px-3 py-2 text-xs text-red-400"
          >
            The working papers cannot be read.
          </p>
        )}
        {droppedEntries && !unreadable && findings.length > 0 && (
          <p
            role="alert"
            className="rounded-lg border border-red-700/40 bg-red-900/10 px-3 py-2 text-xs text-red-400"
          >
            Some working paper entries could not be read.
          </p>
        )}
        {damagedFields && !unreadable && !droppedEntries && (
          <p
            role="alert"
            className="rounded-lg border border-red-700/40 bg-red-900/10 px-3 py-2 text-xs text-red-400"
          >
            Some working paper fields could not be read.
          </p>
        )}
        {findings.length === 0 ? (
          <div
            role={unreadable ? "alert" : undefined}
            className="flex h-40 items-center justify-center rounded-lg border border-[var(--color-border)] text-sm text-[var(--color-text-muted)]"
          >
            {unreadable ? "The working papers cannot be read." : "No findings yet"}
          </div>
        ) : (
          findings
            .slice()
            .sort(
              (a, b) =>
                RESULT_ORDER.indexOf(effectiveResult(a)) -
                RESULT_ORDER.indexOf(effectiveResult(b))
            )
            .map((f) => (
              <FindingCard
                key={f.control_id}
                finding={f}
                effectiveView={effectiveByControl.get(f.control_id)}
                session={session}
              />
            ))
        )}
      </div>

      {/* Gate 3 is approved on the report, not on this board. */}
      {session.phase !== 3 && <ApprovalGate key={session.status} session={session} />}
    </div>
  );
}
