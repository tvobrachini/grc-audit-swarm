import type { ReactElement } from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClientProvider } from "@tanstack/react-query";
import { api } from "@/api/client";
import {
  makeDecision,
  makeDeficiencyView,
  makeEffective,
  makeFindingView,
  makeSession,
  newTestQueryClient,
  renderWithClient,
} from "@/test/testUtils";
import { ReviewerIdentityProvider } from "@/hooks/ReviewerIdentityProvider";
import { DeficiencyDecisions } from "./DeficiencyDecisions";
import { EngagementConclusion } from "./EngagementConclusion";
import { FindingDecisions } from "./FindingDecisions";

vi.mock("@/api/client", async () => {
  const actual = await vi.importActual<typeof import("@/api/client")>("@/api/client");
  return {
    ...actual,
    api: {
      ...actual.api,
      sessions: { ...actual.api.sessions, decisions: { record: vi.fn(), list: vi.fn() } },
    },
  };
});

const record = vi.mocked(api, { deep: true }).sessions.decisions.record;
beforeEach(() => record.mockReset());

/** Renders, and returns a function that shows what the next poll brought. */
function renderPolled(first: ReactElement) {
  const client = newTestQueryClient();
  const wrap = (ui: ReactElement) => <ReviewerIdentityProvider>{ui}</ReviewerIdentityProvider>;
  const { rerender } = renderWithClient(wrap(first), client);
  return (next: ReactElement) =>
    rerender(<QueryClientProvider client={client}>{wrap(next)}</QueryClientProvider>);
}

const newer = makeDecision({
  decision_id: "theirs",
  decided_by: "R. Other",
  rationale: "Their reason.",
});

describe("a newer decision by another reviewer", () => {
  it("must be confirmed before a challenge replaces it", async () => {
    const user = userEvent.setup();
    const ui = (review: typeof newer | null) => (
      <FindingDecisions
        session={makeSession({
          status: "WAITING_HUMAN_GATE_2",
          effective: makeEffective({ findings: [makeFindingView({ review })] }),
        })}
        controlId="CTRL-001"
      />
    );
    const poll = renderPolled(ui(null));
    await user.type(screen.getByPlaceholderText("Your name / ID"), "M. Alvarez");
    await user.click(screen.getByRole("button", { name: "Challenge" }));
    await user.type(screen.getByPlaceholderText(/^rationale/i), "My reason.");
    poll(ui(newer));

    const submit = screen.getByRole("button", { name: "Submit challenge" });
    await user.click(submit);
    expect(record).not.toHaveBeenCalled();
    expect(screen.getByRole("alert")).toHaveTextContent("R. Other recorded a newer decision");
    expect(screen.getByText("Their reason.")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Replace it with mine" }));
    await user.click(submit);
    await waitFor(() =>
      expect(record).toHaveBeenCalledWith(
        "s1",
        expect.objectContaining({ rationale: "My reason.", supersedes: "theirs" })
      )
    );
  });

  it("must be confirmed before a classification, whose fields it does not change", async () => {
    const user = userEvent.setup();
    const ui = (view: ReturnType<typeof makeDeficiencyView>) => (
      <DeficiencyDecisions
        session={makeSession({
          status: "WAITING_HUMAN_GATE_3",
          effective: makeEffective({ deficiencies: [view] }),
        })}
        deficiencyId="DEF-01"
      />
    );
    const poll = renderPolled(ui(makeDeficiencyView()));
    await user.type(screen.getByPlaceholderText("Your name / ID"), "S. Chen");
    await user.click(screen.getByRole("button", { name: "Classify" }));
    poll(
      ui(
        makeDeficiencyView({
          classification_decision: newer,
          effective: {
            classification: "Material Weakness",
            likelihood: "High",
            magnitude: "High",
          },
        })
      )
    );
    expect(screen.getByLabelText("Classification")).toHaveValue("Significant Deficiency");
    const submit = screen.getByRole("button", { name: "Record classification" });
    expect(submit).toBeDisabled();
    await user.click(screen.getByRole("button", { name: "Replace it with mine" }));
    await user.click(submit);
    await waitFor(() =>
      expect(record).toHaveBeenCalledWith(
        "s1",
        expect.objectContaining({
          values: expect.objectContaining({ classification: "Significant Deficiency" }),
          supersedes: "theirs",
        })
      )
    );
  });

  it("must be confirmed before an engagement conclusion replaces it", async () => {
    const user = userEvent.setup();
    const ui = (engagement_conclusion: typeof newer | null) => (
      <EngagementConclusion
        session={makeSession({
          status: "WAITING_HUMAN_GATE_3",
          effective: makeEffective({ engagement_conclusion }),
        })}
      />
    );
    const poll = renderPolled(ui(null));
    await user.click(screen.getByRole("button", { name: /record engagement/i }));
    await user.type(screen.getByPlaceholderText("Your name / ID"), "S. Chen");
    await user.selectOptions(screen.getByLabelText("Conclusion"), "Satisfactory");
    await user.type(screen.getByPlaceholderText(/^rationale/i), "My reason.");
    poll(ui(newer));
    expect(screen.getByRole("button", { name: "Record conclusion" })).toBeDisabled();
    await user.click(screen.getByRole("button", { name: "Replace it with mine" }));
    expect(screen.getByRole("button", { name: "Record conclusion" })).toBeEnabled();
    expect(screen.getByDisplayValue("My reason.")).toBeInTheDocument();
  });
});

it("Cancel on the engagement conclusion discards what was typed", async () => {
  const user = userEvent.setup();
  renderPolled(
    <EngagementConclusion
      session={makeSession({ status: "WAITING_HUMAN_GATE_3", effective: makeEffective() })}
    />
  );
  await user.click(screen.getByRole("button", { name: /record engagement/i }));
  await user.type(screen.getByPlaceholderText(/^rationale/i), "Never mind.");
  await user.click(screen.getByRole("button", { name: "Cancel" }));
  await user.click(screen.getByRole("button", { name: /record engagement/i }));
  expect(screen.getByPlaceholderText(/^rationale/i)).toHaveValue("");
});
