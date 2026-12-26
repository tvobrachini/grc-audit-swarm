import { describe, expect, it, vi, beforeEach } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClientProvider } from "@tanstack/react-query";
import { ApiError, api } from "@/api/client";
import {
  makeDecision,
  makeEffective,
  makeFindingView,
  makeSession,
  newTestQueryClient,
  renderWithClient,
} from "@/test/testUtils";
import { ReviewerIdentityProvider } from "@/hooks/ReviewerIdentityProvider";
import { ReviewerFields } from "./decisions/ReviewerFields";
import { ApprovalGate } from "./ApprovalGate";

vi.mock("@/api/client", async () => {
  const actual = await vi.importActual<typeof import("@/api/client")>("@/api/client");
  return {
    ...actual,
    api: {
      sessions: {
        approve: vi.fn(),
        returnForRework: vi.fn(),
      },
    },
  };
});

const mockedApi = vi.mocked(api, { deep: true });

beforeEach(() => {
  mockedApi.sessions.approve.mockReset();
  mockedApi.sessions.returnForRework.mockReset();
});

describe("ApprovalGate", () => {
  it("shows the SoD rule and requires an approver before approving", async () => {
    renderWithClient(<ApprovalGate session={makeSession()} />);
    expect(screen.getByText(/preparer of this audit cannot approve/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /approve & proceed/i })).toBeDisabled();
  });

  it("shows the Gate 3 distinct-approver rule", () => {
    renderWithClient(
      <ApprovalGate session={makeSession({ status: "WAITING_HUMAN_GATE_3" })} />
    );
    expect(
      screen.getByText(/must be approved by someone other than the Gate 2 approver/i)
    ).toBeInTheDocument();
  });

  it("explains that the preparer may approve in self-review mode", () => {
    renderWithClient(
      <ApprovalGate session={makeSession({ self_review: true, self_review_reason: "Sole practitioner." })} />
    );
    expect(screen.getByText(/Self-review mode: the preparer may approve this gate/i)).toBeInTheDocument();
    expect(screen.queryByText(/preparer of this audit cannot approve/i)).not.toBeInTheDocument();
    expect(screen.getByText(/may be the preparer in self-review mode/i)).toBeInTheDocument();
  });

  it("shows the relaxed Gate 3 rule in self-review mode", () => {
    renderWithClient(
      <ApprovalGate
        session={makeSession({ status: "WAITING_HUMAN_GATE_3", self_review: true })}
      />
    );
    expect(
      screen.getByText(/may also be the Gate 2 approver/i)
    ).toBeInTheDocument();
    expect(
      screen.queryByText(/must be approved by someone other than the Gate 2 approver/i)
    ).not.toBeInTheDocument();
  });

  it("disables Return for rework until notes are entered", async () => {
    const user = userEvent.setup();
    renderWithClient(<ApprovalGate session={makeSession()} />);

    await user.type(screen.getByPlaceholderText("Your name / ID"), "M. Alvarez");
    await user.click(screen.getByRole("button", { name: /return for rework/i }));

    const submit = screen.getByRole("button", { name: /^return for rework$/i });
    expect(submit).toBeDisabled();

    await user.type(
      screen.getByPlaceholderText(/what must change/i),
      "Please add a completeness procedure for CTRL-001."
    );
    expect(submit).toBeEnabled();
  });

  it("submits return-for-rework with phase, human_id and notes", async () => {
    const user = userEvent.setup();
    mockedApi.sessions.returnForRework.mockResolvedValue({
      session_id: "s1",
      name: "Test audit",
      status: "RUNNING_PHASE_1",
      phase: 1,
      needs_input: false,
      created_at: "",
      prepared_by: "J. Rivera, IT Auditor",
    });

    renderWithClient(<ApprovalGate session={makeSession()} />);
    await user.type(screen.getByPlaceholderText("Your name / ID"), "M. Alvarez");
    await user.click(screen.getByRole("button", { name: /return for rework/i }));
    await user.type(screen.getByPlaceholderText(/what must change/i), "Fix the sample size.");
    await user.click(screen.getByRole("button", { name: /^return for rework$/i }));

    await waitFor(() =>
      expect(mockedApi.sessions.returnForRework).toHaveBeenCalledWith(
        "s1",
        1,
        "M. Alvarez",
        "Fix the sample size.",
        1
      )
    );
  });

  describe("at Gate 3", () => {
    const openReturn = async () => {
      const user = userEvent.setup();
      mockedApi.sessions.returnForRework.mockReturnValue(new Promise(() => {}));
      const session = makeSession({ status: "WAITING_HUMAN_GATE_3", phase: 3 });
      const client = newTestQueryClient();
      client.setQueryDefaults(["session"], { gcTime: Infinity });
      renderWithClient(<ApprovalGate session={session} />, client);
      client.setQueryData(["session", "s1"], { ...session, final_report: {} });
      await user.type(screen.getByPlaceholderText("Your name / ID"), "M. Alvarez");
      await user.click(screen.getByRole("button", { name: /return for rework/i }));
      await user.type(screen.getByPlaceholderText(/what must change/i), "Larger sample.");
      return { user, client };
    };

    it("reworks the report unless fieldwork is chosen", async () => {
      const { user } = await openReturn();
      expect(screen.getByLabelText(/what needs rework/i)).toHaveValue("3");
      expect(screen.queryByText(/must be entered again/i)).not.toBeInTheDocument();
      await user.click(screen.getByRole("button", { name: /^return for rework$/i }));
      const call = ["s1", 3, "M. Alvarez", "Larger sample.", 3];
      expect(mockedApi.sessions.returnForRework).toHaveBeenCalledWith(...call);
    });

    it("warns before it sends the audit back to fieldwork", async () => {
      const { user, client } = await openReturn();
      mockedApi.sessions.returnForRework.mockResolvedValue({} as never);
      await user.selectOptions(screen.getByLabelText(/what needs rework/i), "2");
      const warning = screen.getByText(/must be entered again/i);
      expect(warning).toHaveTextContent(/report draft is dropped/i);
      expect(warning).toHaveTextContent(/Gate 2 must be approved again/i);
      expect(warning).toHaveTextContent(/papers or a report that changed/i);
      expect(warning).toHaveTextContent(/management responses/i);
      await user.click(screen.getByRole("button", { name: /^send back to fieldwork$/i }));
      const call = ["s1", 2, "M. Alvarez", "Larger sample.", 3];
      expect(mockedApi.sessions.returnForRework).toHaveBeenCalledWith(...call);
      await waitFor(() =>
        expect(client.getQueryData(["session", "s1"])).toMatchObject({
          status: "RUNNING_PHASE_2",
          phase: 2,
          final_report: null,
        })
      );
    });
  });

  it("sends the gate the form was opened at when the audit has moved on", async () => {
    const user = userEvent.setup();
    mockedApi.sessions.returnForRework.mockRejectedValue(
      new ApiError(409, "Cannot return phase 2 (status=WAITING_HUMAN_GATE_3)")
    );
    const session = makeSession({ status: "WAITING_HUMAN_GATE_2", phase: 2 });
    const { rerender } = renderWithClient(<ApprovalGate session={session} />);
    await user.type(screen.getByPlaceholderText("Your name / ID"), "M. Alvarez");
    await user.click(screen.getByRole("button", { name: /return for rework/i }));
    await user.type(screen.getByPlaceholderText(/what must change/i), "Late.");

    // Gate 2 was approved elsewhere and this tab has not heard of it yet.
    await user.click(screen.getByRole("button", { name: /^return for rework$/i }));
    const call = ["s1", 2, "M. Alvarez", "Late.", 2];
    expect(mockedApi.sessions.returnForRework).toHaveBeenCalledWith(...call);
    expect(await screen.findByRole("alert")).toHaveTextContent(/cannot return phase 2/i);

    // Once it has, the Gate 2 form is gone and nothing carries over to Gate 3.
    rerender(
      <QueryClientProvider client={newTestQueryClient()}>
        <ApprovalGate session={{ ...session, status: "WAITING_HUMAN_GATE_3", phase: 3 }} />
      </QueryClientProvider>
    );
    expect(screen.queryByPlaceholderText(/what must change/i)).not.toBeInTheDocument();
    expect(mockedApi.sessions.returnForRework).toHaveBeenCalledTimes(1);
  });

  it("offers fieldwork rework only at Gate 3", async () => {
    const user = userEvent.setup();
    renderWithClient(
      <ApprovalGate session={makeSession({ status: "WAITING_HUMAN_GATE_2" })} />
    );
    await user.click(screen.getByRole("button", { name: /return for rework/i }));
    expect(screen.queryByLabelText(/what needs rework/i)).not.toBeInTheDocument();
  });

  it("shows the 409 message verbatim on a blocked approval", async () => {
    const user = userEvent.setup();
    mockedApi.sessions.approve.mockRejectedValue(
      new ApiError(
        409,
        "Cannot approve gate 1 (status=WAITING_HUMAN_GATE_1): Segregation of duties: " +
          "'J. Rivera' prepared this audit and cannot perform 'gate_approval' on it. " +
          "A different reviewer must act."
      )
    );

    renderWithClient(<ApprovalGate session={makeSession()} />);
    await user.type(screen.getByPlaceholderText("Your name / ID"), "J. Rivera");
    await user.click(screen.getByRole("button", { name: /approve & proceed/i }));

    await waitFor(() =>
      expect(
        screen.getByText(/Segregation of duties: 'J\. Rivera' prepared this audit/)
      ).toBeInTheDocument()
    );
  });

  it("shows the outstanding-decisions checklist from effective.missing_for_gate", () => {
    renderWithClient(
      <ApprovalGate
        session={makeSession({
          status: "WAITING_HUMAN_GATE_2",
          effective: {
            decisions_required: true,
            deficiency_scale: null,
            findings: [],
            deficiencies: [],
            engagement_conclusion: null,
            missing_for_gate: {
              "2": [
                {
                  gate: 2,
                  subject_type: "finding",
                  subject_id: "CTRL-001",
                  required: ["sign_off", "challenge"],
                  reason: "Needs a reviewer sign-off or challenge (result is Exception).",
                },
              ],
            },
            reviewer_change_rate: {
              subjects_decided: 0,
              subjects_changed: 0,
              rate: null,
              published: false,
            },
            stale_decision_ids: [],
            superseded_decision_ids: [],
          },
        })}
      />
    );

    expect(screen.getByText(/1 decision still needed/i)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /finding CTRL-001/i })).toBeInTheDocument();
    expect(screen.getByText(/Needs a reviewer sign-off or challenge/)).toBeInTheDocument();
  });

  it("renders a 409's missing_decisions as a list instead of a raw error", async () => {
    const user = userEvent.setup();
    mockedApi.sessions.approve.mockRejectedValue(
      new ApiError(409, "Cannot approve gate 2: reviewer decisions are missing.", [
        {
          gate: 2,
          subject_type: "finding",
          subject_id: "CTRL-002",
          required: ["sign_off", "challenge"],
          reason: "Key control not reviewed.",
        },
      ])
    );

    renderWithClient(<ApprovalGate session={makeSession({ status: "WAITING_HUMAN_GATE_2" })} />);
    await user.type(screen.getByPlaceholderText("Your name / ID"), "M. Alvarez");
    await user.click(screen.getByRole("button", { name: /approve & proceed/i }));

    await waitFor(() =>
      expect(screen.getByRole("link", { name: /finding CTRL-002/i })).toBeInTheDocument()
    );
    expect(screen.getByText(/Key control not reviewed/)).toBeInTheDocument();
  });

  it("shares reviewer name with ReviewerIdentityProvider", async () => {
    const user = userEvent.setup();
    renderWithClient(
      <ReviewerIdentityProvider>
        <ReviewerFields />
        <ApprovalGate session={makeSession({ status: "WAITING_HUMAN_GATE_1" })} />
      </ReviewerIdentityProvider>
    );

    const inputs = screen.getAllByPlaceholderText("Your name / ID");
    expect(inputs).toHaveLength(2);
    await user.type(inputs[0], "M. Alvarez");
    expect(inputs[1]).toHaveValue("M. Alvarez");
    expect(screen.getByRole("button", { name: /approve & proceed/i })).toBeEnabled();
  });

  it("resets mutation state when transitioning to a new gate", async () => {
    const user = userEvent.setup();
    mockedApi.sessions.approve.mockResolvedValue({
      session_id: "s1",
      name: "Test audit",
      status: "RUNNING_PHASE_2",
      phase: 2,
      needs_input: false,
      created_at: "",
      prepared_by: "J. Rivera, IT Auditor",
    });

    const client = newTestQueryClient();
    const { rerender } = renderWithClient(
      <ApprovalGate session={makeSession({ status: "WAITING_HUMAN_GATE_1" })} />,
      client
    );
    await user.type(screen.getByPlaceholderText("Your name / ID"), "M. Alvarez");
    await user.click(screen.getByRole("button", { name: /approve & proceed/i }));

    await waitFor(() =>
      expect(screen.queryByRole("button", { name: /approve & proceed/i })).not.toBeInTheDocument()
    );

    rerender(
      <QueryClientProvider client={client}>
        <ApprovalGate session={makeSession({ status: "WAITING_HUMAN_GATE_2" })} />
      </QueryClientProvider>
    );
    expect(screen.getByText(/Gate 2 — Fieldwork Review/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /approve & proceed/i })).toBeInTheDocument();
  });

  it("labels the name and token inputs", () => {
    renderWithClient(<ApprovalGate session={makeSession({ status: "WAITING_HUMAN_GATE_2" })} />);
    expect(screen.getByLabelText(/Approver name \/ ID/)).toHaveAttribute("type", "text");
    expect(screen.getByLabelText(/Reviewer token/)).toHaveAttribute("type", "password");
  });

  it("lists only what an audit without required decisions still needs", () => {
    const missing = (subject_id: string) => ({
      gate: 3,
      subject_type: "finding",
      subject_id,
      required: ["scope_limitation"],
      reason: "Not tested.",
    });
    renderWithClient(
      <ApprovalGate
        session={makeSession({
          status: "WAITING_HUMAN_GATE_3",
          effective: makeEffective({
            decisions_required: false,
            findings: [
              makeFindingView({ control_id: "CTRL-001" }),
              makeFindingView({ control_id: "CTRL-002", has_working_paper: false }),
            ],
            missing_for_gate: { "3": [missing("CTRL-001"), missing("CTRL-002")] },
          }),
        })}
      />
    );
    expect(screen.getByText(/1 decision still needed/i)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "finding CTRL-002" })).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "finding CTRL-001" })).not.toBeInTheDocument();
  });

  it.each([
    [null, 0],
    [makeDecision({ values: { conclusion: "Satisfactory" } }), 1],
  ])("lists an engagement conclusion only if one was recorded (%#)", (conclusion, links) => {
    renderWithClient(
      <ApprovalGate
        session={makeSession({
          status: "WAITING_HUMAN_GATE_3",
          effective: makeEffective({
            decisions_required: false,
            engagement_conclusion: conclusion,
            missing_for_gate: {
              "3": [
                {
                  gate: 3,
                  subject_type: "engagement",
                  subject_id: "engagement",
                  required: ["engagement_conclusion"],
                  reason: "'Satisfactory' contradicts the classification of DEF-01 (High).",
                },
              ],
            },
          }),
        })}
      />
    );
    expect(screen.queryAllByRole("link", { name: "engagement" })).toHaveLength(links);
  });
});
