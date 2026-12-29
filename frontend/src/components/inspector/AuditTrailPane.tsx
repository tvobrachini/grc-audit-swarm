import { clsx } from "clsx";
import { ShieldCheck, ShieldAlert, ShieldQuestion, ShieldX } from "lucide-react";
import type {
  GenerationRunSummary,
  ReviewDecisionRecord,
  SessionDetail,
  TrailEntry,
  TrailVerification,
} from "@/api/client";
import { DECISION_LABELS } from "@/api/status";

interface Props {
  session: SessionDetail;
}

const ACTIONS: Record<string, { verb: string; dot: string }> = {
  audit_created: { verb: "Prepared by", dot: "bg-violet-500" },
  gate_approval: { verb: "Approved by", dot: "bg-green-500" },
  retry: { verb: "Retry requested by", dot: "bg-violet-500" },
  qa_override: { verb: "QA rejection overridden by", dot: "bg-amber-500" },
  return_for_rework: { verb: "Returned for rework by", dot: "bg-red-500" },
  review_decision: { verb: "Recorded by", dot: "bg-sky-500" },
};

/** What an automatic AWS account check found. Only "matched" is a match. */
const ACCOUNT_CHECKS = new Map([
  ["matched", { text: "Matched the expected account", dot: "bg-green-500" }],
  [
    "credentials_only",
    {
      text:
        "No match confirmed: the credentials match, but the account of every scanner file " +
        "record could not be confirmed",
      dot: "bg-amber-500",
    },
  ],
  ["observed", { text: "Account recorded; none was expected", dot: "bg-sky-500" }],
  [
    "mismatch",
    {
      text:
        "Not a match: another account than expected or than in the first attempt, or " +
        "VAULT_ENCRYPTION_KEY was set after the audit was created. Fieldwork stopped",
      dot: "bg-red-500",
    },
  ],
  [
    "scanner_file_mismatch",
    {
      text:
        "Not a match: the scanner file has records that are not from the expected account. " +
        "Fieldwork stopped",
      dot: "bg-red-500",
    },
  ],
  [
    "error",
    { text: "No match confirmed: the check could not be done. Fieldwork stopped", dot: "bg-amber-500" },
  ],
  [
    "unavailable",
    {
      text:
        "No match confirmed: the account could not be read. None was expected, so the run " +
        "continued",
      dot: "bg-amber-500",
    },
  ],
  [
    "skipped",
    {
      text: "No match confirmed: not checked, as no account was expected or it was a demo run",
      dot: "bg-amber-500",
    },
  ],
]);

function accountCheck(result: unknown) {
  const value = typeof result === "string" && result ? result : "no result recorded";
  return (
    ACCOUNT_CHECKS.get(value) ?? { text: `No match confirmed: ${value}`, dot: "bg-amber-500" }
  );
}

function fingerprint(value: unknown) {
  if (value === undefined || value === null) return undefined;
  return typeof value === "string" ? value : "Unreadable";
}

function Detail({ label, value }: { label: string; value?: string }) {
  if (!value) return null;
  return (
    <p className="mt-1 whitespace-pre-wrap break-words text-[11px] text-[var(--color-text-secondary)]">
      <span className="text-[var(--color-text-muted)]">{label}: </span>
      {value}
    </p>
  );
}

/** "Challenge", or "Challenge (superseded)" once it no longer counts. */
function decisionLabel(entry: TrailEntry, decision?: ReviewDecisionRecord) {
  if (!entry.decision_type) return undefined;
  const label = DECISION_LABELS[entry.decision_type] ?? entry.decision_type;
  return decision && decision.state !== "active" ? `${label} (${decision.state})` : label;
}

/** "finding:CTRL-001" → "finding CTRL-001"; the engagement is its own subject. */
function subjectLabel(subject?: string) {
  return subject === "engagement:engagement" ? "engagement" : subject?.replace(":", " ");
}

/** Control IDs are comma-joined, or a JSON list when an ID is blank or holds a
 * comma; those are quoted so it stays clear where each ID starts and ends. */
function idList(raw?: string) {
  if (!raw) return undefined;
  try {
    const ids: unknown = JSON.parse(raw);
    if (Array.isArray(ids)) {
      return ids.map((id) => (String(id).trim() ? `"${id}"` : "(blank ID)")).join(", ");
    }
  } catch {
    // not JSON: the usual comma-joined form
  }
  return raw.split(",").join(", ");
}

function Entry({ entry, decision }: { entry: TrailEntry; decision?: ReviewDecisionRecord }) {
  const action = ACTIONS[entry.action ?? "gate_approval"] ?? {
    verb: "Recorded by",
    dot: "bg-[var(--color-text-muted)]",
  };
  const check = entry.action === "aws_account_checked" ? accountCheck(entry.result) : null;
  return (
    <div className="rounded-lg border border-[var(--color-border)] bg-[var(--color-bg-base)] p-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className={clsx("h-1.5 w-1.5 rounded-full", check?.dot ?? action.dot)} />
        <span className="text-xs font-medium text-[var(--color-text-primary)]">
          {entry.gate}
        </span>
        {entry.self_reviewed === "true" && (
          <span
            title="The preparer of this audit also acted as reviewer on this entry."
            className="ml-auto rounded bg-amber-900/30 px-1.5 py-0.5 text-[10px] font-medium text-amber-300"
          >
            Self-reviewed
          </span>
        )}
        {entry.self_review === "true" && (
          <span
            title="This audit was created in explicit self-review mode."
            className="ml-auto rounded bg-amber-900/30 px-1.5 py-0.5 text-[10px] font-medium text-amber-300"
          >
            Self-review mode
          </span>
        )}
      </div>
      <p className="mt-1 text-[11px] text-[var(--color-text-secondary)]">
        {check ? (
          "Automatic check"
        ) : (
          <>
            {action.verb}{" "}
            <span className="text-[var(--color-text-primary)]">{entry.human}</span>
          </>
        )}
      </p>
      <Detail label="Result" value={check?.text} />
      <Detail label="Expected account" value={fingerprint(entry.expected_account_fingerprint)} />
      <Detail label="Observed account" value={fingerprint(entry.aws_account_fingerprint)} />
      <Detail label="Decision" value={decisionLabel(entry, decision)} />
      <Detail label="Subject" value={subjectLabel(entry.subject)} />
      <Detail label="Rationale" value={decision?.rationale} />
      <Detail label="Returned from" value={entry.returned_from} />
      <Detail
        label="Effect"
        value={
          entry.returned_from &&
          "Report draft dropped; the Gate 2 approval before it no longer counts"
        }
      />
      <Detail label="Reviewer notes" value={entry.notes} />
      <Detail label="Justification" value={entry.reason} />
      <Detail label="QA rejection overridden" value={entry.qa_rejection_reason} />
      <Detail label="Retried from" value={entry.previous_status} />
      <Detail label="Previous reason" value={entry.previous_reason} />
      <Detail
        label="Self-review mode"
        value={entry.self_review === "true" ? "Enabled at audit creation" : undefined}
      />
      <Detail label="Self-review reason" value={entry.self_review_reason} />
      <Detail label="Unverified controls accepted" value={idList(entry.unverified_controls)} />
      <Detail
        label="Passes accepted that the evidence check does not accept"
        value={idList(entry.unsupported_passes)}
      />
      <Detail
        label="Controls without a working paper accepted"
        value={idList(entry.missing_findings)}
      />
      <p className="mt-0.5 text-[11px] text-[var(--color-text-muted)]">
        {new Date(entry.timestamp).toLocaleString()}
      </p>
    </div>
  );
}

const BADGE_CONFIG: Record<
  string,
  { label: string; icon: typeof ShieldCheck; color: string; tooltip: string }
> = {
  ok: {
    label: "Trail intact",
    icon: ShieldCheck,
    color: "text-green-400 border-green-700/40 bg-green-900/10",
    tooltip:
      "Every entry's hash matches its content and the one before it, in order. " +
      "This proves nothing in the recorded trail was edited, reordered or " +
      "removed from the middle — it does not identify who acted, since " +
      "identities here are self-declared, not authenticated.",
  },
  legacy_unchained: {
    label: "Legacy trail (unchained)",
    icon: ShieldQuestion,
    color: "text-amber-400 border-amber-700/40 bg-amber-900/10",
    tooltip:
      "These entries predate hash-chaining and carry no verifiable link " +
      "between them — they are shown as recorded, but cannot be proven " +
      "untampered.",
  },
  broken: {
    label: "Trail broken",
    icon: ShieldX,
    color: "text-red-400 border-red-700/40 bg-red-900/10",
    tooltip:
      "An entry's hash no longer matches its content or the entry before it: " +
      "the recorded trail was edited, reordered, or an entry was removed.",
  },
  truncated: {
    label: "Trail truncated",
    icon: ShieldX,
    color: "text-red-400 border-red-700/40 bg-red-900/10",
    tooltip:
      "The trail has fewer entries than its separately stored anchor recorded: " +
      "entries were removed from the end.",
  },
  anchor_mismatch: {
    label: "Trail rewritten",
    icon: ShieldX,
    color: "text-red-400 border-red-700/40 bg-red-900/10",
    tooltip:
      "The entry at the separately anchored position no longer matches the " +
      "anchored hash: the trail was cut back and extended, or rewritten.",
  },
  anchor_unreadable: {
    label: "Trail not checked (anchor unreadable)",
    icon: ShieldQuestion,
    color: "text-amber-400 border-amber-700/40 bg-amber-900/10",
    tooltip:
      "The separately stored anchor cannot be read, so it is not known whether " +
      "entries were removed from the end.",
  },
  unkeyed: {
    label: "Trail unkeyed",
    icon: ShieldAlert,
    color: "text-amber-400 border-amber-700/40 bg-amber-900/10",
    tooltip:
      "A signing key is configured, but part of the chain is not sealed with " +
      "it — those entries may predate the key, or could have been recomputed " +
      "without it. They cannot be proven untampered.",
  },
  key_unavailable: {
    label: "Trail unverifiable (no key)",
    icon: ShieldQuestion,
    color: "text-amber-400 border-amber-700/40 bg-amber-900/10",
    tooltip:
      "Part of the chain is sealed with a signing key that is not configured " +
      "on this server, so it cannot be recomputed here.",
  },
  artifact_changed: {
    label: "Artifact changed after approval",
    icon: ShieldAlert,
    color: "text-red-400 border-red-700/40 bg-red-900/10",
    tooltip:
      "The hash chain is intact, but an approved artifact's content no longer " +
      "matches the digest recorded at the time it was approved.",
  },
  decision_changed: {
    label: "Decision changed after approval",
    icon: ShieldAlert,
    color: "text-red-400 border-red-700/40 bg-red-900/10",
    tooltip:
      "The hash chain is intact, but a reviewer decision no longer matches " +
      "the digest sealed by the gate approval that covered it.",
  },
  approval_missing: {
    label: "Gate approval missing",
    icon: ShieldAlert,
    color: "text-red-400 border-red-700/40 bg-red-900/10",
    tooltip:
      "The audit has a report, or is marked as completed, without an " +
      "approval of every gate that this needs.",
  },
};

function VerificationBadge({ verification }: { verification: TrailVerification }) {
  const cfg = BADGE_CONFIG[verification.status] ?? {
    label: verification.status,
    icon: ShieldQuestion,
    color: "text-[var(--color-text-muted)] border-[var(--color-border)] bg-[var(--color-bg-elevated)]",
    tooltip: verification.detail,
  };
  const Icon = cfg.icon;
  return (
    <div
      title={verification.detail || cfg.tooltip}
      className={clsx(
        "mb-2 flex items-start gap-2 rounded-lg border px-3 py-2 text-[11px]",
        cfg.color
      )}
    >
      <Icon size={14} className="mt-0.5 shrink-0" />
      <div>
        <p className="font-semibold">{cfg.label}</p>
        <p className="mt-0.5 text-[11px] opacity-80">{cfg.tooltip}</p>
        {["approval_missing", "anchor_unreadable"].includes(verification.status) && (
          <p className="mt-0.5 text-[11px] opacity-80">{verification.detail}</p>
        )}
        {/* A new audit is anchored when it is created, so this is an exception. */}
        {verification.ok && !verification.anchored && verification.entries > 0 && (
          <p className="mt-0.5 text-[11px] opacity-80">
            Not anchored: there is no separately stored anchor to compare with, so
            entries removed from the end would not be noticed.
          </p>
        )}
        {verification.first_broken_index != null && (
          <p className="mt-0.5 text-[11px] opacity-80">
            First problem at entry {verification.first_broken_index}.
          </p>
        )}
        {verification.changed_since_approval.length > 0 && (
          <p className="mt-0.5 text-[11px] opacity-80">
            Affected: {verification.changed_since_approval.join(", ")}
          </p>
        )}
      </div>
    </div>
  );
}

const PHASE_NAMES: Record<number, string> = {
  1: "Phase 1 (Planning)",
  2: "Phase 2 (Fieldwork)",
  3: "Phase 3 (Reporting)",
};

function GenerationRunsCard({ runs }: { runs: GenerationRunSummary[] }) {
  if (!runs || runs.length === 0) return null;
  return (
    <div className="mb-2 space-y-1.5 rounded-lg border border-[var(--color-border)] bg-[var(--color-bg-base)] p-3">
      <p className="text-[11px] font-semibold text-[var(--color-text-muted)]">
        Audit Factory Provenance &amp; Linters
      </p>
      {runs.map((r) => (
        <div
          key={r.run_id}
          className="rounded border border-[var(--color-border)] bg-[var(--color-bg-elevated)] p-2 text-[11px]"
        >
          <div className="flex flex-wrap items-center justify-between gap-1">
            <span className="font-medium text-[var(--color-text-primary)]">
              {PHASE_NAMES[r.phase] ?? `Phase ${r.phase}`}
            </span>
            <div className="flex flex-wrap items-center gap-1 text-[11px]">
              {r.cross_family_verified ? (
                <span className="rounded bg-green-900/30 px-1.5 py-0.5 text-green-400">
                  Different model family
                </span>
              ) : r.demo_mode ? (
                <span className="rounded bg-violet-900/30 px-1.5 py-0.5 text-violet-400">
                  Demo Fixture
                </span>
              ) : (
                <span className="rounded bg-amber-900/30 px-1.5 py-0.5 text-amber-400">
                  Single-Family
                </span>
              )}
              {r.linter_passed === true && (
                <span className="rounded bg-green-900/30 px-1.5 py-0.5 text-green-400">
                  Linters D1–D14 Passed
                </span>
              )}
              {r.linter_passed === false && (
                <span className="rounded bg-red-900/30 px-1.5 py-0.5 text-red-400">
                  {r.linter_violations?.length ?? 1} Linter Advisory
                </span>
              )}
              {r.linter_passed === null && r.ended_at && (
                <span className="rounded bg-amber-900/30 px-1.5 py-0.5 text-amber-400">
                  Linters did not run
                </span>
              )}
            </div>
          </div>
          <p className="mt-1 text-[11px] text-[var(--color-text-secondary)]">
            Drafter: <span className="font-mono">{r.model}</span>
            {r.drafter_family ? ` (${r.drafter_family})` : ""} &middot; Critic:{" "}
            <span className="font-mono">{r.qa_model}</span>
            {r.qa_family ? ` (${r.qa_family})` : ""}
          </p>
        </div>
      ))}
    </div>
  );
}

/** Approvals, returns, retries and QA overrides, oldest first, with the
 * hash-chain verification result shown at the top. */
export function AuditTrailPane({ session }: Props) {
  return (
    <div className="space-y-2">
      {session.trail_verification && (
        <VerificationBadge verification={session.trail_verification} />
      )}
      {session.generation_runs && session.generation_runs.length > 0 && (
        <GenerationRunsCard runs={session.generation_runs} />
      )}
      {session.approval_trail.length === 0 && (
        <p className="text-xs text-[var(--color-text-muted)] opacity-50">
          No approvals recorded yet
        </p>
      )}
      {session.approval_trail.map((entry, i) =>
        entry ? (
          <Entry
            key={i}
            entry={entry}
            decision={session.review_decisions.find((d) => d.decision_id === entry.decision_id)}
          />
        ) : (
          <p key={i} className="text-[11px] text-red-400">
            Entry {i + 1} of the trail is unreadable
          </p>
        )
      )}
    </div>
  );
}
