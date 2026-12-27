import type { ReactElement } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { SessionDetail } from "@/api/client";
import {
  makeDeficiencyView,
  makeEffective,
  makeFindingView,
  makeSession,
  renderWithClient,
} from "@/test/testUtils";
import { ReviewerIdentityProvider } from "@/hooks/ReviewerIdentityProvider";
import { ApprovalGate } from "./ApprovalGate";
import { PhaseRecovery } from "./PhaseRecovery";
import { DeficiencyDecisions } from "./decisions/DeficiencyDecisions";
import { EngagementConclusion } from "./decisions/EngagementConclusion";
import { FindingDecisions } from "./decisions/FindingDecisions";

// The server refuses every action on an audit whose trail does not verify.
const DETAIL =
  "Nothing was changed. The approval trail does not verify (broken): Entry 2 was edited. The " +
  "stored audit was edited or damaged: restore the sessions file and the anchor file " +
  "(TRAIL_ANCHORS_PATH) from the same backup.";
const TYPED = "Typed by the reviewer.";

const show = (ui: ReactElement) =>
  renderWithClient(<ReviewerIdentityProvider>{ui}</ReviewerIdentityProvider>);
const refuse = (detail: string) =>
  new Response(JSON.stringify({ detail }), { status: 409 });
const fetchMock = vi.fn();

beforeEach(() => {
  fetchMock.mockReset().mockImplementation(async () => refuse(DETAIL));
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => vi.unstubAllGlobals());

const gate = (n: number, fields: Partial<SessionDetail> = {}) =>
  makeSession({ status: `WAITING_HUMAN_GATE_${n}`, phase: n, ...fields });
const rejected = makeSession({ status: "QA_REJECTED_PHASE_1", racm_plan: { risks: [] } });
const recovery = (
  <PhaseRecovery session={rejected} problem={{ kind: "qa_rejected", phase: 1 }} />
);
const deficiency = (
  <DeficiencyDecisions
    session={gate(3, { effective: makeEffective({ deficiencies: [makeDeficiencyView()] }) })}
    deficiencyId="DEF-01"
  />
);
const finding = (n: number, result = "Exception") => {
  const view = makeFindingView();
  return (
    <FindingDecisions
      session={gate(n, {
        effective: makeEffective({
          findings: [{ ...view, effective: { ...view.effective, result } }],
        }),
      })}
      controlId="CTRL-001"
    />
  );
};

describe("an action refused because the trail does not verify", () => {
  it.each([
    ["gate approval", <ApprovalGate session={gate(1)} />, null, null, /Approve & Proceed/],
    [
      "return for rework",
      <ApprovalGate session={gate(1)} />,
      /Return for rework/,
      /What must change/,
      /^Return for rework$/,
    ],
    ["retry", recovery, null, null, /^Retry/],
    ["QA override", recovery, /Approve despite/, /Why is proceeding/, /Accept draft/],
    ["sign-off", finding(2), null, null, /^Sign off/],
    ["challenge", finding(2), /^Challenge$/, "Rationale (required)", /Submit challenge/],
    [
      "scope limitation",
      finding(3, "Not tested"),
      /^Record scope limitation$/,
      /Scope limitation as it will/,
      /^Record scope limitation$/,
    ],
  ])("%s: shows the whole reason and keeps what was typed", async (_, ui, open, field, submit) => {
    const user = userEvent.setup();
    show(ui);
    await user.type(screen.getByPlaceholderText("Your name / ID"), "M. Alvarez");
    if (open) await user.click(screen.getByRole("button", { name: open }));
    if (field) await user.type(screen.getByPlaceholderText(field), TYPED);
    await user.click(screen.getAllByRole("button", { name: submit }).at(-1)!);

    expect((await screen.findByRole("alert")).textContent).toBe(DETAIL);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(screen.getByPlaceholderText("Your name / ID")).toHaveValue("M. Alvarez");
    if (field) expect(screen.getByPlaceholderText(field)).toHaveValue(TYPED);
  });

  it("engagement conclusion: shows the whole reason and keeps what was typed", async () => {
    const user = userEvent.setup();
    show(<EngagementConclusion session={gate(3, { effective: makeEffective() })} />);
    await user.click(screen.getByRole("button", { name: /Record engagement conclusion/ }));
    await user.type(screen.getByPlaceholderText("Your name / ID"), "M. Alvarez");
    await user.selectOptions(screen.getByLabelText("Conclusion"), "Unsatisfactory");
    await user.type(screen.getByPlaceholderText("Rationale (required)"), TYPED);
    await user.click(screen.getByRole("button", { name: "Record conclusion" }));
    expect((await screen.findByRole("alert")).textContent).toBe(DETAIL);
    expect(screen.getByLabelText("Conclusion")).toHaveValue("Unsatisfactory");
    expect(screen.getByPlaceholderText("Rationale (required)")).toHaveValue(TYPED);
  });

  it("deficiency classification: shows the whole reason and keeps what was typed", async () => {
    const user = userEvent.setup();
    show(deficiency);
    await user.type(screen.getByPlaceholderText("Your name / ID"), "M. Alvarez");
    await user.click(screen.getByRole("button", { name: /classif/i }));
    await user.type(screen.getByPlaceholderText(/rationale/i), TYPED);
    await user.click(screen.getAllByRole("button", { name: /classif/i }).at(-1)!);
    expect((await screen.findByRole("alert")).textContent).toBe(DETAIL);
    expect(screen.getByPlaceholderText(/rationale/i)).toHaveValue(TYPED);
  });

  it.each([
    ["gate", <ApprovalGate session={gate(1)} />, /Approve & Proceed/, /Return for rework/, /What must change/, /^Return for rework$/],
    ["recovery", recovery, /^Retry/, /Approve despite/, /Why is proceeding/, /Accept draft/],
  ])("%s: replaces the older error of the other action", async (_, ui, first, open, field, second) => {
    const user = userEvent.setup();
    fetchMock.mockImplementationOnce(async () => refuse("An older error."));
    show(ui);
    await user.type(screen.getByPlaceholderText("Your name / ID"), "M. Alvarez");
    await user.click(screen.getByRole("button", { name: first }));
    expect(await screen.findByRole("alert")).toHaveTextContent("An older error.");
    await user.click(screen.getByRole("button", { name: open }));
    await user.type(screen.getByPlaceholderText(field), TYPED);
    await user.click(screen.getAllByRole("button", { name: second }).at(-1)!);
    expect(await screen.findByText(DETAIL)).toBeVisible();
    expect(screen.queryByText(/An older error/)).not.toBeInTheDocument();
  });
});
