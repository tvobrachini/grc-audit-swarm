/** Marks a RACM control accepted by a QA override without a working paper. */
export function NoWorkingPaper() {
  return (
    <span
      title="Nobody prepared a working paper for this RACM control: there is no conclusion to rely on, only a gap to report."
      className="shrink-0 rounded bg-amber-900/30 px-2 py-0.5 text-[11px] font-semibold text-amber-400"
    >
      no working paper
    </span>
  );
}
