import type { ReactElement } from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { api, type FindingView, type MissingDecision, type SessionDetail } from "@/api/client";
import { makeEffective, makeFindingView, makeSession, renderWithClient } from "@/test/testUtils";
import { ReviewerIdentityProvider } from "@/hooks/ReviewerIdentityProvider";
import { FindingsBoard } from "./FindingsBoard";
import { ReportView } from "./ReportView";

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
const scrollIntoView = vi.fn();

beforeEach(() => {
  record.mockReset();
  scrollIntoView.mockReset();
  Element.prototype.scrollIntoView = scrollIntoView;
});

const NOT_TESTED = {
  tod_conclusion: "Not tested",
  toe_conclusion: "Not tested",
  result: "Not tested",
  preliminary_deficiency: false,
};

/** As GET /api/sessions/{id} sends a RACM control the working papers leave out. */
function withoutPaper(control_id: string, key_control: boolean): FindingView {
  return makeFindingView({
    control_id,
    key_control,
    has_working_paper: false,
    draft: NOT_TESTED,
    effective: NOT_TESTED,
    review_required_for_gate_2: key_control,
  });
}

/** CTRL-01 has a paper; key CTRL-02 and non-key CTRL-03 do not. */
function session(gate: 2 | 3, missing: Omit<MissingDecision, "gate" | "subject_type">[]) {
  return makeSession({
    status: `WAITING_HUMAN_GATE_${gate}`,
    phase: gate,
    working_papers: {
      findings: [
        {
          control_id: "CTRL-01",
          vault_id_reference: "",
          exact_quote_from_evidence: "",
          test_conclusion: "Fine.",
          result: "No exception",
        },
      ],
    },
    final_report: gate === 3 ? { executive_summary: "Summary." } : null,
    effective: makeEffective({
      findings: [
        makeFindingView({
          control_id: "CTRL-01",
          has_working_paper: true,
          effective: { ...NOT_TESTED, tod_conclusion: "Effective", result: "No exception" },
        }),
        withoutPaper("CTRL-02", true),
        withoutPaper("CTRL-03", false),
      ],
      missing_for_gate: {
        [gate]: missing.map((m) => ({ gate, subject_type: "finding", ...m })),
      },
    }),
  });
}

const renderInProvider = (ui: ReactElement) =>
  renderWithClient(<ReviewerIdentityProvider>{ui}</ReviewerIdentityProvider>);

const card = (id: string) => document.getElementById(`decision-finding-${id}`)!;

describe("RACM controls without a working paper", () => {
  it("get a marked card at Gate 2, reachable from the checklist, that takes decisions", async () => {
    const user = userEvent.setup();
    renderInProvider(
      <FindingsBoard
        session={session(2, [
          {
            subject_id: "CTRL-02",
            required: ["sign_off", "challenge"],
            reason: "Needs a reviewer sign-off or challenge (key control; no working paper).",
          },
        ])}
      />
    );
    for (const id of ["CTRL-02", "CTRL-03"]) {
      expect(within(card(id)).getByText("no working paper")).toBeInTheDocument();
    }
    expect(within(card("CTRL-01")).queryByText("no working paper")).not.toBeInTheDocument();
    expect(screen.getByText("2 × Not tested")).toBeInTheDocument();

    await user.click(screen.getByRole("link", { name: "finding CTRL-02" }));
    expect(scrollIntoView.mock.contexts[0]).toBe(card("CTRL-02"));

    const gap = within(card("CTRL-02"));
    expect(gap.getByRole("button", { name: "Challenge" })).toBeInTheDocument();
    // Pasted, not typed: every key would render all the cards again.
    await user.click(gap.getByLabelText("Your name / ID"));
    await user.paste("M. Alvarez");
    await user.click(gap.getByRole("button", { name: "Sign off" }));
    await waitFor(() =>
      expect(record).toHaveBeenCalledWith(
        "s1",
        expect.objectContaining({ decision_type: "sign_off", subject_id: "CTRL-02" })
      )
    );
  });

  it("take a scope limitation at Gate 3, key control or not", async () => {
    const user = userEvent.setup();
    renderInProvider(
      <ReportView
        session={session(3, [
          {
            subject_id: "CTRL-03",
            required: ["scope_limitation"],
            reason:
              "RACM control without a working paper: record how it is reported as a scope limitation.",
          },
        ])}
      />
    );
    expect(within(card("CTRL-02")).getByText("no working paper")).toBeInTheDocument();
    await user.click(screen.getByRole("link", { name: "finding CTRL-03" }));
    expect(scrollIntoView.mock.contexts[0]).toBe(card("CTRL-03"));

    const gap = within(card("CTRL-03"));
    expect(gap.getByText("no working paper")).toBeInTheDocument();
    await user.type(gap.getByLabelText("Your name / ID"), "S. Chen");
    await user.click(gap.getByRole("button", { name: /record scope limitation/i }));
    await user.type(gap.getByPlaceholderText(/scope limitation as it will/i), "Held outside AWS.");
    await user.click(gap.getAllByRole("button", { name: /record scope limitation/i })[1]);
    await waitFor(() =>
      expect(record).toHaveBeenCalledWith(
        "s1",
        expect.objectContaining({
          decision_type: "scope_limitation",
          subject_id: "CTRL-03",
          rationale: "Held outside AWS.",
        })
      )
    );
  });

  it("adds no cards when the server does not send has_working_paper", () => {
    const old: SessionDetail = session(2, []);
    old.effective!.findings.forEach((f) => delete f.has_working_paper);
    renderWithClient(<FindingsBoard session={old} />);
    expect(card("CTRL-01")).toBeInTheDocument();
    expect(card("CTRL-02")).toBeNull();
    expect(screen.queryByText("no working paper")).not.toBeInTheDocument();
  });
});
