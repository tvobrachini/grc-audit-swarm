import { expect, it } from "vitest";
import { screen, within } from "@testing-library/react";
import { RACMTree } from "./RACMTree";
import type { PlanNotes } from "@/api/client";
import { makeSession, renderWithClient } from "@/test/testUtils";

const notes: PlanNotes = {
  risks_without_control: [{ id: "RISK-02", text: "Late detection" }],
  risk_list_known: true,
  suggestions: [{ id: "CTRL-01", text: "Check MFA Delete" }],
};
const show = (plan_notes: PlanNotes | undefined, phase = 1) =>
  renderWithClient(<RACMTree session={makeSession({ phase, plan_notes })} />);
const panel = () => screen.getByRole("region", { name: "Before you approve" });

it("lists uncovered risks and suggestions before the approval button", () => {
  show(notes);
  const [risk, suggestion] = within(panel()).getAllByRole("listitem");
  expect(risk).toHaveTextContent("RISK-02 Late detection");
  expect(suggestion).toHaveTextContent("CTRL-01 Check MFA Delete");
  expect(within(panel()).queryByText(/^Every risk ID in the list has a control/)).toBeNull();
  const approve = screen.getByRole("button", { name: "Approve & Proceed" });
  expect(panel().compareDocumentPosition(approve)).toBe(Node.DOCUMENT_POSITION_FOLLOWING);
});

it("says that every listed risk is covered only if the list is known", () => {
  const none = { risks_without_control: [], suggestions: [] };
  const { unmount } = show({ ...none, risk_list_known: true });
  expect(within(panel()).getByText(/^Every risk ID in the list has a control/)).toBeVisible();
  unmount();
  show({ ...none, risk_list_known: false });
  expect(within(panel()).queryByText(/^Every risk ID in the list has a control/)).toBeNull();
  expect(within(panel()).getByText(/cannot be named here/)).toBeVisible();
});

it.each([
  [undefined, 1],
  [notes, 3],
])("shows nothing without notes or after Gate 1", (planNotes, phase) => {
  show(planNotes, phase);
  expect(screen.queryByRole("region", { name: "Before you approve" })).toBeNull();
});
