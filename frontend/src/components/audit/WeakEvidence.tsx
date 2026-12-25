import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api, type SessionDetail, type TrailEntry } from "@/api/client";
import { OpenEvidenceRecord } from "./EvidenceRecord";

interface CitedFinding {
  control_id: string;
  vault_id_reference?: string;
  exact_quote_from_evidence?: string;
  toe_conclusion?: string;
  result?: string | null;
}

/** Whether the finding must have a quote in the vault. Mirrors
 * unverified_findings (src/swarm/evidence.py): only an untested control may go
 * without one. */
function needsQuote(f: CitedFinding): boolean {
  return (
    !!f.exact_quote_from_evidence?.trim() ||
    (f.result !== "Not tested" && f.toe_conclusion !== "Not tested")
  );
}

/** QA overrides of the fieldwork that stand behind the papers approved at
 * Gate 2, or may: entries from before trail digests existed cannot be matched
 * to a draft. One of another draft does not count, as in
 * AuditFlow._accepted_by_override. */
function fieldworkOverrides(trail: TrailEntry[]) {
  const approved = trail
    .filter((e) => e.action === "gate_approval" && e.gate === "Gate 2 (Fieldwork)")
    .at(-1)?.artifact_digest;
  return trail
    .filter((e) => e.action === "qa_override" && e.gate === "QA Override (Fieldwork)")
    .map((entry) => ({ entry, matched: !!approved && entry.artifact_digest === approved }))
    .filter(({ entry, matched }) => matched || !approved || !entry.artifact_digest);
}

/** RACM controls without a working paper, or null if that cannot be told: the
 * RACM or the server's view of the findings is missing or leaves some out. */
function controlsWithoutPaper(session: SessionDetail): string[] | null {
  const racm = session.racm_plan as {
    risks?: { controls: { control_id: string }[] }[];
  } | null;
  const views = new Map((session.effective?.findings ?? []).map((f) => [f.control_id, f]));
  const planned = racm?.risks?.flatMap((r) => r.controls.map((c) => c.control_id));
  if (!planned?.every((id) => views.get(id)?.has_working_paper !== undefined)) return null;
  return [...views.values()].filter((f) => f.has_working_paper === false).map((f) => f.control_id);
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
  // Papers that no longer fit the schema arrive as they were stored, or not at all.
  const stored = (session.working_papers as { findings?: unknown } | null)?.findings;
  const findings = Array.isArray(stored) ? (stored as CitedFinding[]) : null;
  const views = new Map((session.effective?.findings ?? []).map((f) => [f.control_id, f]));
  const cited = (findings ?? [])
    .filter((f) => needsQuote(f) || f.vault_id_reference)
    .map((f) => ({
      id: f.control_id,
      vaultId: f.vault_id_reference ?? "",
      quote: f.exact_quote_from_evidence ?? "",
      needsQuote: needsQuote(f),
      passes: (views.get(f.control_id)?.effective.result ?? f.result) === "No exception",
    }));
  const record = (id: string) => cited.find((f) => f.id === id && f.vaultId);
  const { data: checks } = useQuery({
    queryKey: ["verify-all", session.session_id, cited],
    queryFn: () =>
      Promise.all(
        cited.map(async ({ vaultId, quote, ...finding }) => ({
          ...finding,
          // Through the badges' cache entries, so both show the same answer.
          // null: the check itself failed.
          ...(await qc
            .fetchQuery({
              queryKey: ["verify", session.session_id, vaultId, quote],
              queryFn: () => api.evidence.verify(vaultId, quote, session.session_id),
            })
            .then(
              (r) => ({
                verified: r.verified,
                collection: r.collection_status,
                objection: r.pass_objection,
              }),
              () => ({ verified: null, collection: undefined, objection: undefined })
            )),
        }))
      ),
  });

  const idsWhere = (test: (check: NonNullable<typeof checks>[number]) => boolean) =>
    (checks ?? []).filter(test).map((c) => c.id);
  const overrides = fieldworkOverrides(session.approval_trail);
  const noPaper = findings ? controlsWithoutPaper(session) : [];

  const rows: { label: string; ids: string[] }[] = [
    { label: "Quote missing or does not verify in the vault now:", ids: idsWhere((c) => c.verified === false && c.needsQuote) },
    { label: "Quote could not be checked now:", ids: idsWhere((c) => c.verified === null) },
    {
      label: 'Evidence does not support "No exception":',
      ids: idsWhere((c) => c.passes && !!c.objection),
    },
    {
      label: "Some reads behind the cited evidence failed:",
      ids: idsWhere((c) => c.collection === "partial"),
    },
    {
      label: "Nothing usable was read for the cited evidence:",
      ids: idsWhere((c) => c.collection === "failed"),
    },
    { label: "No working paper:", ids: noPaper ?? [] },
  ].filter((row) => row.ids.length > 0);
  if (!findings) {
    rows.push({
      label: "The working papers cannot be read, so the evidence was not checked.",
      ids: [],
    });
  }
  if (!noPaper) {
    rows.push({
      label: "Could not check whether every control in the plan has a working paper.",
      ids: [],
    });
  }
  for (const { entry, matched } of overrides) {
    const ids = [...splitIds(entry.unverified_controls), ...splitIds(entry.missing_findings)];
    rows.push({
      label:
        (matched
          ? `Fieldwork accepted by ${entry.human} after a QA rejection.`
          : `A fieldwork draft was accepted by ${entry.human} after a QA rejection; it could not be matched to the approved draft.`) +
        (entry.reason ? ` ${entry.human}'s reason: "${entry.reason}".` : " No reason recorded.") +
        (ids.length > 0 ? " Controls:" : ""),
      ids,
    });
    const passes = splitIds(entry.unsupported_passes);
    if (passes.length > 0) {
      rows.push({
        label: `${entry.human} also accepted "No exception" without supporting evidence:`,
        ids: passes,
      });
    }
  }

  if (rows.length === 0) {
    const quotes =
      cited.some((f) => f.needsQuote)
        ? "Every evidence quote verifies in the vault now."
        : "No finding has an evidence quote to check.";
    return (
      <p className="shrink-0 text-[11px] text-[var(--color-text-muted)]">
        {checks
          ? `${quotes} No QA override of the fieldwork, no control without a working paper.`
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
      {rows.map(({ label, ids }, row) => (
        <div key={row} className="break-words">
          {label}{" "}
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
              {record(id) && (
                <span className="ml-1">
                  <OpenEvidenceRecord
                    compact
                    sessionId={session.session_id}
                    vaultId={record(id)!.vaultId}
                    controlId={id}
                    quote={record(id)!.quote}
                  />
                </span>
              )}
            </span>
          ))}
        </div>
      ))}
      {!checks && <p>Checking evidence quotes...</p>}
    </section>
  );
}
