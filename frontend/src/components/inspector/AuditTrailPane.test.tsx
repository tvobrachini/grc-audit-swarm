import { describe, expect, it } from "vitest";
import { screen } from "@testing-library/react";
import { render } from "@testing-library/react";
import { makeRun, makeSession } from "@/test/testUtils";
import { AuditTrailPane } from "./AuditTrailPane";
import type { TrailEntry, TrailVerification } from "@/api/client";

function verification(overrides: Partial<TrailVerification>): TrailVerification {
  return {
    ok: false,
    status: "ok",
    entries: 1,
    legacy_entries: 0,
    first_broken_index: null,
    keyed: false,
    anchored: false,
    head_hash: null,
    changed_since_approval: [],
    decisions_changed: [],
    detail: "",
    ...overrides,
  };
}

describe("AuditTrailPane", () => {
  it("renders an 'ok' badge with an honest tooltip", () => {
    const session = makeSession({
      trail_verification: verification({ ok: true, status: "ok", detail: "Chain intact." }),
    });
    render(<AuditTrailPane session={session} />);
    expect(screen.getByText("Trail intact")).toBeInTheDocument();
    expect(screen.getByText(/does not identify who acted/i)).toBeInTheDocument();
  });

  function accountCheck(fields: Partial<TrailEntry>) {
    const entry = {
      gate: "AWS account check (Fieldwork)",
      human: "",
      timestamp: "2026-12-01T10:00:00Z",
      action: "aws_account_checked",
      ...fields,
    };
    return render(<AuditTrailPane session={makeSession({ approval_trail: [entry] })} />);
  }

  it("shows an AWS account check as automatic, with its result and fingerprints", () => {
    accountCheck({
      result: "matched",
      expected_account_fingerprint: "sha256:aaaaaaaaaaaaaaaa",
      aws_account_fingerprint: "sha256:bbbbbbbbbbbbbbbb",
    });
    expect(screen.getByText("Automatic check")).toBeInTheDocument();
    expect(screen.queryByText(/Recorded by/)).not.toBeInTheDocument();
    expect(screen.getByText("Matched the expected account")).toBeInTheDocument();
    expect(screen.getByText("sha256:aaaaaaaaaaaaaaaa")).toBeInTheDocument();
    expect(screen.getByText("sha256:bbbbbbbbbbbbbbbb")).toBeInTheDocument();
  });

  it.each([
    ["mismatch", /^Not a match: another account than expected or than in the first attempt, or VAULT_ENCRYPTION_KEY was set after the audit was created. Fieldwork stopped$/],
    ["scanner_file_mismatch", /^Not a match: the scanner file has records that are not from the expected account. Fieldwork stopped$/],
    ["credentials_only", /^No match confirmed: the credentials match, but the account of every scanner file record could not be confirmed$/],
    ["error", /^No match confirmed: the check could not be done. Fieldwork stopped/],
    ["unavailable", /^No match confirmed: the account could not be read.*the run continued/],
    ["skipped", /^No match confirmed: not checked/],
    ["observed", /^Account recorded; none was expected/],
    ["some_new_result", /^No match confirmed: some_new_result$/],
    ["constructor", /^No match confirmed: constructor$/],
    [undefined, /^No match confirmed: no result recorded$/],
    [{ damaged: true } as never, /^No match confirmed: no result recorded$/],
  ])("does not read as a match when the account check says %s", (result, text) => {
    accountCheck({ result });
    expect(screen.getByText(text)).toBeInTheDocument();
    expect(screen.queryByText(/^Matched/)).not.toBeInTheDocument();
  });

  it.each([
    ["matched", "bg-green-500"],
    ["mismatch", "bg-red-500"],
    ["scanner_file_mismatch", "bg-red-500"],
    ["credentials_only", "bg-amber-500"],
    ["observed", "bg-sky-500"],
    ["error", "bg-amber-500"],
    ["unavailable", "bg-amber-500"],
    ["skipped", "bg-amber-500"],
    ["some_new_result", "bg-amber-500"],
  ])("colours the account check %s %s", (result, colour) => {
    const { container } = accountCheck({ result });
    expect(container.querySelector(".rounded-full")).toHaveClass(colour);
  });

  it("does not crash on damaged fingerprints or entries", () => {
    const entry = {
      gate: "AWS account check (Fieldwork)",
      human: "",
      timestamp: "2026-12-01T10:00:00Z",
      action: "aws_account_checked",
      result: "matched",
      expected_account_fingerprint: { a: 1 },
      aws_account_fingerprint: 5,
    };
    render(
      <AuditTrailPane session={makeSession({ approval_trail: [null, entry] as never })} />
    );
    expect(screen.getByText("Entry 1 of the trail is unreadable")).toBeInTheDocument();
    expect(screen.getAllByText("Unreadable")).toHaveLength(2);
  });

  it("shows that a return from Gate 3 cancelled the Gate 2 approval", () => {
    const entry = {
      gate: "Return for rework (Fieldwork)",
      human: "M. Alvarez",
      timestamp: "2026-12-01T10:00:00Z",
      action: "return_for_rework",
      notes: "Larger sample.",
    };
    const { rerender } = render(
      <AuditTrailPane session={makeSession({ approval_trail: [entry] })} />
    );
    expect(screen.queryByText(/no longer counts/)).not.toBeInTheDocument();
    const returned = { ...entry, returned_from: "Gate 3 (Reporting)" };
    rerender(<AuditTrailPane session={makeSession({ approval_trail: [returned] })} />);
    expect(screen.getByText("Gate 3 (Reporting)")).toBeInTheDocument();
    expect(
      screen.getByText(/report draft dropped; the Gate 2 approval before it no longer counts/i)
    ).toBeInTheDocument();
  });

  it("renders a 'legacy' badge", () => {
    const session = makeSession({
      trail_verification: verification({ status: "legacy_unchained", legacy_entries: 3 }),
    });
    render(<AuditTrailPane session={session} />);
    expect(screen.getByText("Legacy trail (unchained)")).toBeInTheDocument();
  });

  it("renders a 'broken at index N' badge", () => {
    const session = makeSession({
      trail_verification: verification({ status: "broken", first_broken_index: 2 }),
    });
    render(<AuditTrailPane session={session} />);
    expect(screen.getByText("Trail broken")).toBeInTheDocument();
    expect(screen.getByText(/First problem at entry 2/)).toBeInTheDocument();
  });

  it("renders an 'approval_missing' badge that names the gate", () => {
    const detail = "There is a report, but no approval at Gate 2 (Fieldwork).";
    const session = makeSession({
      trail_verification: verification({ status: "approval_missing", detail }),
    });
    render(<AuditTrailPane session={session} />);
    expect(screen.getByText("Gate approval missing")).toBeInTheDocument();
    expect(screen.getByText(detail)).toBeInTheDocument();
  });

  it("shows an unreadable anchor in amber, with what to do", () => {
    const detail = "The trail anchor file trail_anchors.json cannot be opened.";
    render(
      <AuditTrailPane
        session={makeSession({
          trail_verification: verification({ status: "anchor_unreadable", detail }),
        })}
      />
    );
    const label = screen.getByText("Trail not checked (anchor unreadable)");
    expect(label.closest("[title]")).toHaveClass("text-amber-400");
    expect(screen.getByText(detail)).toBeInTheDocument();
  });

  it.each([
    [{ status: "ok", ok: true, anchored: false }, true],
    [{ status: "ok", ok: true, anchored: true }, false],
    [{ status: "ok", ok: true, anchored: false, entries: 0 }, false],
    [{ status: "legacy_unchained", anchored: false }, false],
  ])("says that an intact trail is not anchored: %o", (fields, shown) => {
    render(
      <AuditTrailPane
        session={makeSession({ trail_verification: verification(fields) })}
      />
    );
    expect(screen.queryAllByText(/^Not anchored:/)).toHaveLength(shown ? 1 : 0);
  });

  it("renders an 'anchor_mismatch' badge", () => {
    const session = makeSession({
      trail_verification: verification({ status: "anchor_mismatch" }),
    });
    render(<AuditTrailPane session={session} />);
    expect(screen.getByText("Trail rewritten")).toBeInTheDocument();
  });

  it("renders a 'truncated' badge", () => {
    const session = makeSession({
      trail_verification: verification({ status: "truncated" }),
    });
    render(<AuditTrailPane session={session} />);
    expect(screen.getByText("Trail truncated")).toBeInTheDocument();
  });

  it("renders an 'artifact changed' badge naming the affected gate", () => {
    const session = makeSession({
      trail_verification: verification({
        status: "artifact_changed",
        changed_since_approval: ["Gate 2 (Fieldwork)"],
      }),
    });
    render(<AuditTrailPane session={session} />);
    expect(screen.getByText("Artifact changed after approval")).toBeInTheDocument();
    expect(screen.getByText(/Gate 2 \(Fieldwork\)/)).toBeInTheDocument();
  });

  it("marks self-reviewed actions and shows the self-review mode on creation", () => {
    const { rerender } = render(
      <AuditTrailPane
        session={makeSession({
          approval_trail: [
            {
              gate: "Gate 1 (Planning)",
              human: "Pat Preparer",
              timestamp: "2026-01-01T00:00:00",
              action: "gate_approval",
            },
          ],
        })}
      />
    );
    expect(screen.queryByText("Self-reviewed")).not.toBeInTheDocument();

    rerender(
      <AuditTrailPane
        session={makeSession({
          approval_trail: [
            {
              gate: "Audit created",
              human: "Pat Preparer",
              timestamp: "2026-01-01T00:00:00",
              action: "audit_created",
              self_review: "true",
              self_review_reason: "Sole practitioner.",
            },
            {
              gate: "Gate 1 (Planning)",
              human: "Pat Preparer",
              timestamp: "2026-01-01T00:01:00",
              action: "gate_approval",
              self_reviewed: "true",
            },
          ],
        })}
      />
    );
    expect(screen.getByText("Self-review mode")).toBeInTheDocument();
    expect(screen.getByText(/Sole practitioner\./)).toBeInTheDocument();
    expect(screen.getByText("Self-reviewed")).toBeInTheDocument();
  });

  it("renders return_for_rework entries with notes", () => {
    const session = makeSession({
      approval_trail: [
        {
          gate: "Return for rework (Planning)",
          human: "M. Alvarez, IT Audit Manager",
          timestamp: "2026-01-01T00:00:00",
          action: "return_for_rework",
          notes: "Add a completeness procedure for the population.",
        },
      ],
    });
    render(<AuditTrailPane session={session} />);
    expect(screen.getByText(/Returned for rework by/)).toBeInTheDocument();
    expect(
      screen.getByText(/Add a completeness procedure for the population/)
    ).toBeInTheDocument();
  });

  it("names a recorded decision, its subject, rationale and state", () => {
    const entry = {
      gate: "Review decision (Fieldwork)",
      human: "M. Alvarez",
      timestamp: "2026-01-01T00:00:00",
      action: "review_decision",
      decision_id: "d1",
      decision_type: "challenge",
      subject: "finding:CTRL-001",
    };
    const session = makeSession({
      approval_trail: [
        entry,
        {
          ...entry,
          decision_id: "d2",
          decision_type: "engagement_conclusion",
          subject: "engagement:engagement",
        },
      ],
      review_decisions: [
        {
          decision_id: "d1",
          phase: 2,
          artifact: "working_papers",
          draft_digest: "x",
          subject_type: "finding",
          subject_id: "CTRL-001",
          decision_type: "challenge",
          values: {},
          rationale: "One quarter only.",
          decided_by: "M. Alvarez",
          identity_source: "declared",
          decided_at: "2026-01-01T00:00:00Z",
          supersedes: null,
          state: "superseded",
        },
      ],
    });
    render(<AuditTrailPane session={session} />);
    expect(screen.getByText("Challenge (superseded)")).toBeInTheDocument();
    expect(screen.getByText("finding CTRL-001")).toBeInTheDocument();
    expect(screen.getByText("One quarter only.")).toBeInTheDocument();
    expect(screen.getByText("Engagement conclusion")).toBeInTheDocument();
    expect(screen.getByText("engagement")).toBeInTheDocument();
  });

  it.each([
    ["CTRL-02,CTRL-03", "CTRL-02, CTRL-03"],
    ['["AC-2, AC-3", ""]', '"AC-2, AC-3", (blank ID)'],
  ])("lists the controls a QA override accepted (%s)", (raw, shown) => {
    const session = makeSession({
      approval_trail: [
        {
          gate: "QA Override (Fieldwork)",
          human: "Ivan In-Charge",
          timestamp: "2026-01-01T00:00:00",
          action: "qa_override",
          missing_findings: raw,
          unverified_controls: raw,
          unsupported_passes: raw,
        },
      ],
    });
    render(<AuditTrailPane session={session} />);
    for (const label of [
      "Controls without a working paper accepted:",
      "Unverified controls accepted:",
      "Passes accepted that the evidence check does not accept:",
    ]) {
      expect(screen.getByText(label).parentElement).toHaveTextContent(`${label} ${shown}`);
    }
  });

  it("says when the linters did not run, but not while the phase is running", () => {
    const run = {
      run_id: "r1",
      phase: 1,
      started_at: "2026-01-01T00:00:00",
      ended_at: "2026-01-01T00:01:00",
      provider: "p",
      model: "m",
      qa_provider: "p",
      qa_model: "m",
      linter_passed: null,
      demo_mode: false,
      attempts: 1,
      outcome: "error",
    };
    const { rerender } = render(
      <AuditTrailPane session={makeSession({ generation_runs: [run] })} />
    );
    expect(screen.getByText("Linters did not run")).toBeInTheDocument();
    rerender(
      <AuditTrailPane session={makeSession({ generation_runs: [{ ...run, ended_at: null }] })} />
    );
    expect(screen.queryByText("Linters did not run")).not.toBeInTheDocument();
  });

  it("says the QA model is from another family, not that a jury reviewed the draft", () => {
    const run = { ...makeRun("r1", 1), cross_family_verified: true };
    render(<AuditTrailPane session={makeSession({ generation_runs: [run] })} />);
    expect(screen.getByText("Different model family")).toBeInTheDocument();
    expect(screen.queryByText(/PoLL/)).not.toBeInTheDocument();
  });
});
