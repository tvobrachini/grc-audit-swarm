import type { PlanNotes as Notes } from "@/api/client";

/** What the person at Gate 1 would not see in the matrix: risks that no control
 * covers, and the suggestions inside the test steps. Information only. */
export function PlanNotes({ notes }: { notes: Notes }) {
  const { risks_without_control: risks, risk_list_known, suggestions } = notes;
  return (
    <section
      aria-label="Before you approve"
      className="shrink-0 space-y-3 rounded-lg border border-[var(--color-border)] bg-[var(--color-bg-elevated)] p-3 text-[11px] text-[var(--color-text-secondary)]"
    >
      <div className="space-y-1">
        <p className="text-xs font-semibold text-amber-400">
          Risks without a control ({risks.length})
        </p>
        <NoteList items={risks} idClass="text-amber-400" />
        {!risk_list_known ? (
          <p>
            The risk list behind this plan was not stored or could not be read, so a
            risk that was left out of the plan cannot be named here.
          </p>
        ) : (
          <p className="text-[var(--color-text-muted)]">
            {risks.length === 0 && "Every risk ID in the list has a control. "}
            Compared by ID with the risk list this plan was drafted from. If the plan was
            corrected in an automatic retry, risks that came up only then are not compared.
          </p>
        )}
      </div>
      <div className="space-y-1">
        <p className="text-xs font-semibold text-violet-400">
          Suggestions, not in the scope ({suggestions.length})
        </p>
        <NoteList items={suggestions} idClass="text-violet-400" />
        <p className="text-[var(--color-text-muted)]">
          {suggestions.length > 0
            ? "For information: fieldwork is told not to base a conclusion on them. To make one a control, return the plan for rework."
            : 'No test step starts with "Suggestion".'}
        </p>
      </div>
    </section>
  );
}

function NoteList({ items, idClass }: { items: Notes["suggestions"]; idClass: string }) {
  return (
    <ul className="space-y-1">
      {items.map(({ id, text }, i) => (
        <li key={i} className="break-words">
          <span className={`font-mono ${idClass}`}>{id}</span> {text}
        </li>
      ))}
    </ul>
  );
}
