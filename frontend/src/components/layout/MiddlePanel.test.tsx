import { beforeEach, describe, expect, it, vi } from "vitest";
import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClientProvider } from "@tanstack/react-query";
import { api, setReviewerToken, type SessionDetail } from "@/api/client";
import {
  makeDeficiencyView,
  makeEffective,
  makeFindingView,
  makeSession,
  newTestQueryClient,
  renderWithClient,
} from "@/test/testUtils";
import { ReviewerIdentityProvider } from "@/hooks/ReviewerIdentityProvider";
import { MiddlePanel } from "./MiddlePanel";

vi.mock("@/api/client", async () => {
  const actual = await vi.importActual<typeof import("@/api/client")>("@/api/client");
  return {
    ...actual,
    api: {
      ...actual.api,
      sessions: {
        ...actual.api.sessions,
        retry: vi.fn(),
        qaOverride: vi.fn(),
        decisions: { record: vi.fn(), list: vi.fn() },
      },
    },
  };
});

const mockedApi = vi.mocked(api, { deep: true });

/** Renders one audit and returns a function that switches to another, as the
 * sidebar does when both audits are already in the query cache. */
function renderPanel(first: SessionDetail) {
  const client = newTestQueryClient();
  const panel = (session: SessionDetail) => (
    <ReviewerIdentityProvider>
      <MiddlePanel session={session} events={[]} onDeleted={vi.fn()} />
    </ReviewerIdentityProvider>
  );
  const { rerender } = renderWithClient(panel(first), client);
  return (session: SessionDetail) =>
    rerender(<QueryClientProvider client={client}>{panel(session)}</QueryClientProvider>);
}

function gate2(session_id: string, name: string): SessionDetail {
  return makeSession({
    session_id,
    name,
    status: "WAITING_HUMAN_GATE_2",
    phase: 2,
    working_papers: {
      findings: [
        {
          control_id: "CTRL-001",
          vault_id_reference: "",
          exact_quote_from_evidence: "",
          test_conclusion: "MFA is missing for two users.",
          result: "Exception",
        },
      ],
    },
    effective: makeEffective({ findings: [makeFindingView()] }),
  });
}

function qaRejected(session_id: string): SessionDetail {
  return makeSession({
    session_id,
    status: "QA_REJECTED_PHASE_1",
    racm_plan: { risks: [] },
    qa_rejection_reason: "No completeness procedure.",
  });
}

const nameInputs = () => screen.getAllByPlaceholderText("Your name / ID");

beforeEach(() => {
  setReviewerToken("");
  mockedApi.sessions.retry.mockReset();
});

describe("MiddlePanel: switching audits", () => {
  it("does not carry an unsaved challenge to another audit", async () => {
    const user = userEvent.setup();
    const show = renderPanel(gate2("a", "Audit A"));
    await user.type(nameInputs()[0], "M. Alvarez");
    await user.click(screen.getByRole("button", { name: /challenge/i }));
    await user.type(screen.getByPlaceholderText("Rationale (required)"), "Only true of audit A.");

    show(gate2("b", "Audit B"));

    expect(screen.getByText("Audit B")).toBeInTheDocument();
    expect(screen.queryByDisplayValue("Only true of audit A.")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /submit challenge/i })).not.toBeInTheDocument();
  });

  it("does not carry a QA-override justification to another audit", async () => {
    const user = userEvent.setup();
    const show = renderPanel(qaRejected("a"));
    await user.click(screen.getByRole("button", { name: /approve despite/i }));
    await user.type(screen.getByPlaceholderText(/why is proceeding/i), "Fine for audit A.");

    show(qaRejected("b"));

    expect(screen.queryByDisplayValue("Fine for audit A.")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /accept draft/i })).not.toBeInTheDocument();
  });

  it("keeps the reviewer's name and token, which belong to the person", async () => {
    const user = userEvent.setup();
    const show = renderPanel(gate2("a", "Audit A"));
    await user.type(nameInputs()[0], "M. Alvarez");
    await user.type(screen.getAllByPlaceholderText(/reviewer token/i)[0], "tok-123");

    show(gate2("b", "Audit B"));

    expect(nameInputs()[0]).toHaveValue("M. Alvarez");
    expect(screen.getAllByPlaceholderText(/reviewer token/i)[0]).toHaveValue("tok-123");
  });
});

describe("MiddlePanel: drafts within one audit", () => {
  it("keeps a half-written challenge when the finding card is collapsed", async () => {
    const user = userEvent.setup();
    renderPanel(gate2("a", "Audit A"));
    await user.type(nameInputs()[0], "M. Alvarez");
    await user.click(screen.getByRole("button", { name: /challenge/i }));
    await user.type(screen.getByPlaceholderText("Rationale (required)"), "Half-written");

    const card = screen.getByRole("button", { name: /CTRL-001/ });
    await user.click(card);
    expect(card).toHaveAttribute("aria-expanded", "false");
    expect(screen.getByPlaceholderText("Rationale (required)")).not.toBeVisible();
    await user.click(card);

    expect(screen.getByDisplayValue("Half-written")).toBeVisible();
  });

  it("keeps an open challenge when Challenge is clicked again", async () => {
    const user = userEvent.setup();
    renderPanel(gate2("a", "Audit A"));
    await user.type(nameInputs()[0], "M. Alvarez");
    await user.click(screen.getByRole("button", { name: "Challenge" }));
    await user.type(screen.getByPlaceholderText("Rationale (required)"), "Half-written");
    await user.click(screen.getByRole("button", { name: "Challenge" }));

    expect(screen.getByDisplayValue("Half-written")).toBeVisible();
  });

  it("keeps a write-up when another form is opened, and drops it on cancel", async () => {
    const user = userEvent.setup();
    renderPanel(
      makeSession({
        status: "WAITING_HUMAN_GATE_3",
        phase: 3,
        final_report: {
          deficiency_evaluations: [
            {
              deficiency_id: "DEF-01",
              title: "MFA gap",
              related_findings: [],
              compensating_controls: "None.",
              likelihood: "Medium",
              magnitude: "High",
              classification: "Significant Deficiency",
              rationale: "Two users.",
            },
          ],
        },
        effective: makeEffective({ deficiencies: [makeDeficiencyView()] }),
      })
    );
    await user.type(nameInputs()[0], "S. Chen");
    await user.click(screen.getByRole("button", { name: "Write-up" }));
    await user.type(screen.getByLabelText("Criteria"), "Policy 4.2 requires MFA.");

    await user.click(screen.getByRole("button", { name: "Management response" }));
    expect(screen.getByLabelText("Criteria")).not.toBeVisible();
    expect(screen.getByLabelText("Response text")).toBeVisible();

    await user.click(screen.getByRole("button", { name: "Write-up" }));
    expect(screen.getByLabelText("Criteria")).toBeVisible();
    expect(screen.getByLabelText("Criteria")).toHaveValue("Policy 4.2 requires MFA.");

    await user.click(screen.getAllByRole("button", { name: "Cancel" })[0]);
    await user.click(screen.getByRole("button", { name: "Write-up" }));
    expect(screen.getByLabelText("Criteria")).toHaveValue("");
  });

  it("opens a collapsed card again when saving its decision fails", async () => {
    const user = userEvent.setup();
    let fail!: (error: Error) => void;
    mockedApi.sessions.decisions.record.mockReturnValue(
      new Promise((_, reject) => {
        fail = reject;
      })
    );
    renderPanel(gate2("a", "Audit A"));
    await user.type(nameInputs()[0], "M. Alvarez");
    await user.click(screen.getByRole("button", { name: "Sign off" }));
    await user.click(screen.getByRole("button", { name: /CTRL-001/ }));
    fail(new Error("Not saved"));

    expect(await screen.findByText("Not saved")).toBeVisible();
  });
});
