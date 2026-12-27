import { memo, useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { FileSearch, ShieldCheck, ShieldX, X } from "lucide-react";
import { api, ApiError, type EvidenceRecord, type LineRange } from "@/api/client";
import { LoadError } from "@/components/ui/LoadError";
import { useDialogFocus } from "@/hooks/useDialogFocus";

/** Lines per block: the browser lays out only the blocks near the view
 * (content-visibility), and all of the text can still be searched and copied. */
const BLOCK_LINES = 500;
const LINE_HEIGHT = 18;
/** A short quote can occur on every line of a large record. */
const MAX_PLACES = 50;

/** "line 3" or "lines 1-2, 4". */
function linesText(ranges: LineRange[]): string {
  const one = ranges.length === 1 && ranges[0][0] === ranges[0][1];
  const parts = ranges.map(([first, last]) => (first === last ? first : `${first}-${last}`));
  return `${one ? "line" : "lines"} ${parts.join(", ")}`;
}

interface Mark {
  start: number;
  end: number;
  opens: boolean;
  closes: boolean;
}

/** Match wanted inside text, anchoring to the end (or start) when the quote
 * carried a line break there. Falls back to indexOf for synthetic/whole-line ranges. */
function findInRange(
  text: string,
  wanted: string,
  from: number,
  startsWithBreak: boolean,
  trail: string
): number {
  if (wanted && trail) {
    // text is joined with "\n", so a "\r" before the split "\n" stays on text.
    const cr = trail.startsWith("\r") && text.endsWith("\r") ? "\r" : "";
    const endAt = text.length - cr.length;
    const at = endAt - wanted.length;
    if (at >= from && (!startsWithBreak || at === 0) && text.slice(at, endAt) === wanted) {
      return at;
    }
  }
  if (wanted && startsWithBreak && from === 0 && text.startsWith(wanted)) {
    return 0;
  }
  return text.indexOf(wanted, from);
}

/** The part of each line to highlight, by line number. A scanner record accepts
 * whole lines whatever the spaces around them; those are highlighted whole. */
function quoteMarks(lines: string[], quote: string, places: LineRange[]): Map<number, Mark[]> {
  const marks = new Map<number, Mark[]>();
  // As in _quote_lines (src/swarm/evidence.py): a line break at an end is no line.
  const startsWithBreak = /^[\r\n]/.test(quote);
  const trail = quote.match(/[\r\n]+$/)?.[0] ?? "";
  const wanted = quote.replace(/^[\r\n]+|[\r\n]+$/g, "");
  let cursorLine = 0;
  let cursorCol = 0;
  places.forEach(([first, last]) => {
    const text = lines.slice(first - 1, last).join("\n");
    const from = first === cursorLine ? cursorCol : 0;
    const found = findInRange(text, wanted, from, startsWithBreak, trail);
    const start = found < 0 ? 0 : found;
    const end = found < 0 ? text.length : found + wanted.length;
    if (found >= 0) {
      let lastOffset = 0;
      for (let n = first; n < last; n++) lastOffset += lines[n - 1].length + 1;
      cursorLine = last;
      cursorCol = Math.max(end - lastOffset, 0);
    }
    let offset = 0;
    for (let n = first; n <= last; n++) {
      const length = lines[n - 1].length;
      const mark = {
        start: Math.max(start - offset, 0),
        end: Math.min(end - offset, length),
        opens: n === first,
        closes: n === last,
      };
      marks.set(n, [...(marks.get(n) ?? []), mark]);
      offset += length + 1;
    }
  });
  for (const [n, lineMarks] of marks) {
    if (lineMarks.length < 2) continue;
    lineMarks.sort((a, b) => a.start - b.start || a.end - b.end);
    const merged: Mark[] = [{ ...lineMarks[0] }];
    for (const next of lineMarks.slice(1)) {
      const cur = merged[merged.length - 1];
      if (next.start < cur.end || (next.start === cur.start && next.end === cur.end)) {
        cur.end = Math.max(cur.end, next.end);
        cur.opens = cur.opens || next.opens;
        cur.closes = cur.closes || next.closes;
      } else {
        merged.push({ ...next });
      }
    }
    marks.set(n, merged);
  }
  return marks;
}

/** Lines first..last, numbered by .evidence-line in index.css. */
function Lines({
  lines,
  first,
  last,
  marks,
}: {
  lines: string[];
  first: number;
  last: number;
  marks: Map<number, Mark[]>;
}) {
  const rows: ReactNode[] = [];
  for (let n = first; n <= last; n++) {
    const line = lines[n - 1];
    const parts: ReactNode[] = [];
    let pos = 0;
    (marks.get(n) ?? []).forEach(({ start, end, opens, closes }, i) => {
      parts.push(
        line.slice(pos, start),
        <mark key={`${start}-${end}-${i}`} className="bg-violet-500/40 text-white underline">
          {opens && <span className="sr-only select-none">(quote starts: </span>}
          {line.slice(start, end)}
          {closes && <span className="sr-only select-none"> quote ends)</span>}
        </mark>
      );
      pos = end;
    });
    rows.push(
      <div key={n} data-line={n} className="evidence-line">
        {parts.length > 0 ? [...parts, line.slice(pos)] : line}
      </div>
    );
  }
  return (
    <div
      style={{
        contentVisibility: "auto",
        containIntrinsicHeight: `auto ${(last - first + 1) * LINE_HEIGHT}px`,
      }}
    >
      {rows}
    </div>
  );
}

const EvidenceText = memo(function EvidenceText({
  text,
  failed,
  quote,
  places,
}: {
  text: string;
  failed: LineRange[];
  quote: string;
  places: LineRange[];
}) {
  const box = useRef<HTMLDivElement>(null);
  const lines = useMemo(() => text.split("\n"), [text]);
  const marks = useMemo(() => quoteMarks(lines, quote, places), [lines, quote, places]);
  const showQuote = () => {
    box.current?.querySelector("mark")?.scrollIntoView({ block: "center" });
  };
  useEffect(showQuote, [marks]);

  const blocks: ReactNode[] = [];
  const addRead = (first: number, last: number) => {
    for (let n = first; n <= last; n += BLOCK_LINES) {
      const end = Math.min(n + BLOCK_LINES - 1, last);
      blocks.push(<Lines key={n} lines={lines} first={n} last={end} marks={marks} />);
    }
  };
  let next = 1;
  for (const [first, last] of failed) {
    addRead(next, first - 1);
    const at = linesText([[first, last]]);
    const label = `L${at.slice(1)}: not evidence, a read failed`;
    blocks.push(
      <div
        key={first}
        role="group"
        aria-label={label}
        className="border-y border-dashed border-amber-700/60 bg-amber-900/20"
      >
        <p className="select-none px-2 font-sans font-semibold text-amber-400">
          {label}
        </p>
        <Lines lines={lines} first={first} last={last} marks={marks} />
      </div>
    );
    next = last + 1;
  }
  addRead(next, lines.length);

  return (
    <>
      {marks.size > 0 && (
        <button
          type="button"
          onClick={showQuote}
          className="self-start rounded border border-[var(--color-border)] px-2 py-1 text-[11px] text-[var(--color-text-secondary)] hover:bg-[var(--color-bg-elevated)]"
        >
          Go to quote
        </button>
      )}
      <div
        ref={box}
        role="region"
        aria-label="Evidence text"
        tabIndex={0}
        className="min-h-48 flex-1 overflow-y-auto rounded-lg border border-[var(--color-border)] bg-[var(--color-bg-base)] py-2 font-mono text-[11px] text-[var(--color-text-primary)] outline-none focus-visible:border-violet-500"
        style={{ lineHeight: `${LINE_HEIGHT}px` }}
      >
        {blocks}
      </div>
    </>
  );
});

const NO_PLACES: LineRange[] = [];

function RecordBody({
  record,
  controlId,
  quote,
}: {
  record: EvidenceRecord;
  controlId: string;
  quote: string;
}) {
  const citation = record.citations.find((c) => c.control_id === controlId && c.quote === quote);
  const places = citation?.quote_lines ?? NO_PLACES;
  const shown = useMemo(() => places.slice(0, MAX_PLACES), [places]);
  const others = [...new Set(record.citations.map((c) => c.control_id))].filter(
    (id) => id !== controlId
  );
  const fields = [
    ["Source", record.source],
    ["Operation", record.operation],
    ["Region", record.region || (Array.isArray(record.regions) ? record.regions.join(", ") : null)],
    ["Collected", record.collected_at && `${record.collected_at.slice(0, 19).replace("T", " ")} UTC`],
    ["Caller", record.caller_identity],
    ["Collection", record.collection_status],
    ["Digest", record.digest && `${record.digest} (${record.digest_algorithm})`],
  ];
  return (
    <>
      {record.verified ? (
        <p className="flex items-center gap-1.5 text-xs text-green-400">
          <ShieldCheck size={14} className="shrink-0" />
          The record matches its digest now. The digest does not cover the source and the
          collection time.
        </p>
      ) : (
        <p role="alert" className="flex items-start gap-1.5 text-xs text-red-400">
          <ShieldX size={14} className="mt-0.5 shrink-0" />
          <span>
            This record does not verify: {record.problem}. Its text is not shown, and the
            fields below are what the stored record says.
          </span>
        </p>
      )}
      <dl className="grid grid-cols-[max-content_minmax(0,1fr)] gap-x-4 gap-y-1 text-[11px]">
        {fields.map(([label, value]) => (
          <div key={label} className="contents">
            <dt className="text-[var(--color-text-muted)]">{label}</dt>
            <dd className="break-all text-[var(--color-text-secondary)]">
              {value || "not recorded"}
            </dd>
          </div>
        ))}
      </dl>
      <div className="text-xs text-[var(--color-text-secondary)]">
        {record.verified &&
          (shown.length > 0 ? (
            <p>
              Quote cited by {controlId}: {linesText(shown)}
              {places.length > shown.length &&
                ` and ${places.length - shown.length} more; the first ${MAX_PLACES} are highlighted`}
              .
            </p>
          ) : quote ? (
            <p className="break-words text-red-400">
              The quote cited by {controlId} does not verify in this record: "{quote}"
            </p>
          ) : (
            <p>{controlId} cites this record without a quote.</p>
          ))}
        {others.length > 0 && <p>Also cited by {others.join(", ")}.</p>}
      </div>
      {record.text !== null && (
        <EvidenceText
          text={record.text}
          failed={record.failed_lines}
          quote={quote}
          places={shown}
        />
      )}
    </>
  );
}

interface Props {
  sessionId: string;
  vaultId: string;
  /** The finding it is opened from: its quote is the one highlighted. */
  controlId: string;
  quote: string;
}

function EvidenceDialog({ sessionId, vaultId, controlId, quote, onClose }: Props & { onClose: () => void }) {
  const dialogRef = useRef<HTMLDivElement>(null);
  useDialogFocus(dialogRef, onClose);
  // Not kept once closed: opening it again checks the digest again.
  const { data, error, isError, refetch } = useQuery({
    queryKey: ["evidence", sessionId, vaultId],
    queryFn: () => api.evidence.get(sessionId, vaultId),
    retry: false,
    gcTime: 0,
  });
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-sm">
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-label="Evidence record"
        className="flex max-h-full w-full max-w-5xl flex-col gap-3 overflow-y-auto rounded-xl border border-[var(--color-border)] bg-[var(--color-bg-surface)] p-6 shadow-2xl"
      >
        <div className="flex items-center justify-between gap-4">
          <div className="min-w-0">
            <h2 className="text-base font-semibold text-[var(--color-text-primary)]">
              Evidence record
            </h2>
            <p className="break-all font-mono text-[11px] text-violet-400">{vaultId}</p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close"
            className="rounded p-1 text-[var(--color-text-muted)] hover:bg-[var(--color-bg-elevated)] hover:text-[var(--color-text-primary)]"
          >
            <X size={16} />
          </button>
        </div>
        {isError ? (
          error instanceof ApiError && error.status === 404 ? (
            <p role="alert" className="text-xs text-red-400">
              The vault has no record with this ID for this audit.
            </p>
          ) : (
            <LoadError
              title="Could not load the evidence record"
              error={error}
              onRetry={() => refetch()}
            />
          )
        ) : data ? (
          <RecordBody record={data} controlId={controlId} quote={quote} />
        ) : (
          <p role="status" className="text-xs text-[var(--color-text-muted)]">
            Loading the evidence record…
          </p>
        )}
      </div>
    </div>
  );
}

/** Opens the vault record that a finding cites. `compact`: an icon,
 * for a line that names several controls. */
export function OpenEvidenceRecord({ compact = false, ...cited }: Props & { compact?: boolean }) {
  const [open, setOpen] = useState(false);
  const close = useCallback(() => setOpen(false), []);
  const label = compact ? `Open the evidence record of ${cited.controlId}` : undefined;
  return (
    <>
      <button
        type="button"
        onClick={() => setOpen(true)}
        aria-label={label}
        title={label}
        className="inline-flex items-center gap-1 rounded border border-[var(--color-border)] px-1.5 py-0.5 font-sans text-[11px] text-[var(--color-text-secondary)] hover:bg-[var(--color-bg-elevated)]"
      >
        <FileSearch size={11} className="text-violet-400" />
        {!compact && "Open evidence record"}
      </button>
      {open && <EvidenceDialog {...cited} onClose={close} />}
    </>
  );
}
