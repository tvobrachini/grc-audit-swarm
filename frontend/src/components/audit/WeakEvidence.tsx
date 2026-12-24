import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api, type SessionDetail, type TrailEntry } from "@/api/client";

interface CitedFinding {
  control_id: string;
  vault_id_reference?: string;
  exact_quote_from_evidence?: string;
  toe_conclusion?: string;
  result?: string | null;
}

/** Findings that must have a quote in the vault. Mirrors unverified_findings
 * (src/swarm/evidence.py): only an untested control may go without one. */
function citedFindings(session: SessionDetail): CitedFinding[] {
  const papers = session.working_papers as { findings?: CitedFinding[] } | null;
  return (papers?.findings ?? []).filter(
    (f) =>
      f.exact_quote_from_evidence?.trim() ||
      (f.result !== "Not tested" && f.toe_conclusion !== "Not tested")
  );
}

/** The QA override behind the working papers approved at Gate 2, if any. As in
 * AuditFlow._accepted_by_override, one of an earlier draft does not count. */
function fieldworkOverride(trail: TrailEntry[]): TrailEntry | undefined {
  const digest = trail
    .filter((e) => e.action === "gate_approval" && e.artifact === "working_papers")
    .at(-1)?.artifact_digest;
  if (!digest) return undefined;
  return trail.filter((e) => e.action === "qa_override" && e.artifact_digest === digest).at(-1);
}

/** Control IDs from a trail value; mirrors _split_ids in audit_flow.py. */
function splitIds(raw = ""): string[] {
  try {
    const ids: unknown = JSON.parse(raw);
    if (Array.isArray(ids)) return ids.map(String);
  } catch {
    // not JSON: the usual comma-joined form
  }
  return raw.split(",").filter(Boolean);
}

interface Props {
  session: SessionDetail;
  onOpenFinding: (controlId: string) => void;
}

/** What the final approver should look at in the fieldwork first. Quotes are
 * checked again whenever this is shown: the vault may have changed since the
 * findings board was reviewed at Gate 2. */
export function WeakEvidence({ session, onOpenFinding }: Props) {
  const qc = useQueryClient();
  const cited = citedFindings(session).map((f) => ({
    id: f.control_id,
    vaultId: f.vault_id_reference ?? "",
    quote: f.exact_quote_from_evidence ?? "",
  }));
  const { data: checks } = useQuery({
    queryKey: ["verify-all", session.session_id, cited],
    queryFn: () =>
      Promise.all(
        cited.map(async ({ id, vaultId, quote }) => ({
          id,
          // Through the badges' cache entries, so both show the same answer.
          // null: the check itself failed.
          verified: await qc
            .fetchQuery({
              queryKey: ["verify", session.session_id, vaultId, quote],
              queryFn: () => api.evidence.verify(vaultId, quote, session.session_id),
            })
            .then(
              (r) => r.verified,
              () => null
            ),
        }))
      ),
  });

  const idsWhere = (verified: boolean | null) =>
    (checks ?? []).filter((c) => c.verified === verified).map((c) => c.id);
  const override = fieldworkOverride(session.approval_trail);
  const noPaper = (session.effective?.findings ?? [])
    .filter((f) => f.has_working_paper === false)
    .map((f) => f.control_id);

  const rows = [
    { label: "Quote missing or does not verify in the vault now", ids: idsWhere(false) },
    { label: "Quote could not be checked now", ids: idsWhere(null) },
    { label: "No working paper", ids: noPaper },
  ].filter((row) => row.ids.length > 0);
  if (override) {
    rows.push({
      label: `Fieldwork accepted by ${override.human} despite a QA rejection ("${override.reason ?? ""}")`,
      ids: [...splitIds(override.unverified_controls), ...splitIds(override.missing_findings)],
    });
  }

  if (rows.length === 0) {
    return (
      <p className="shrink-0 text-[11px] text-[var(--color-text-muted)]">
        {checks
          ? "Every evidence quote verifies in the vault now. No QA override of the fieldwork, no control without a working paper."
          : "Checking evidence quotes..."}
      </p>
    );
  }
  return (
    <section
      aria-label="Weak evidence"
      className="shrink-0 space-y-1 rounded-lg border border-red-700/40 bg-red-900/10 p-3 text-[11px] text-[var(--color-text-secondary)]"
    >
      <p className="text-xs font-semibold text-red-400">Weak evidence</p>
      {rows.map(({ label, ids }) => (
        <p key={label} className="break-words">
          {label}
          {ids.length > 0 && ": "}
          {[...new Set(ids)].map((id, i) => (
            <span key={id}>
              {i > 0 && ", "}
              <a
                href={`#decision-finding-${id}`}
                onClick={(e) => {
                  e.preventDefault();
                  onOpenFinding(id);
                }}
                className="font-mono text-sky-400 underline hover:text-sky-300"
              >
                {id.trim() ? id : "(blank ID)"}
              </a>
            </span>
          ))}
        </p>
      ))}
      {!checks && <p>Checking evidence quotes...</p>}
    </section>
  );
}
