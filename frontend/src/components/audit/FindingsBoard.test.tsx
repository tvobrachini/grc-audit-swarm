import { describe, expect, it, vi } from "vitest";
import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClientProvider } from "@tanstack/react-query";
import { renderWithClient, makeSession, newTestQueryClient } from "@/test/testUtils";
import { FindingsBoard } from "./FindingsBoard";

vi.mock("@/api/client", async () => {
  const actual = await vi.importActual<typeof import("@/api/client")>("@/api/client");
  return {
    ...actual,
    api: {
      ...actual.api,
      evidence: { verify: vi.fn().mockResolvedValue({ vault_id: "v1", verified: true }) },
    },
  };
});

function sessionWithFindings(findings: unknown[]) {
  return makeSession({
    status: "WAITING_HUMAN_GATE_2",
    phase: 2,
    working_papers: { theme: "IAM review", findings },
  });
}

describe("FindingsBoard", () => {
  it("renders ToD/ToE conclusions, items tested and exceptions", async () => {
    const user = userEvent.setup();
    const finding = {
      control_id: "CTRL-001",
      vault_id_reference: "vault-1",
      exact_quote_from_evidence: "MFA is enforced for all IAM users.",
      tod_conclusion: "Effective",
      toe_conclusion: "Effective",
      toe_basis: "Full population inspected for the period.",
      items_tested: 25,
      exceptions_noted: 0,
      result: "No exception",
      preliminary_deficiency: false,
      test_conclusion: "MFA enforcement confirmed for the full sample.",
    };
    renderWithClient(<FindingsBoard session={sessionWithFindings([finding])} />);

    // Collapsed by default for a "No exception" finding; open it.
    await user.click(screen.getByText("CTRL-001"));

    expect(screen.getAllByText("Effective", { selector: "p" }).length).toBe(2);
    expect(screen.getByText(/Full population inspected for the period/)).toBeInTheDocument();
    expect(screen.getByText("25")).toBeInTheDocument();
    expect(screen.getAllByText("0").length).toBeGreaterThan(0);
  });

  it("renders a 'Not tested' finding without a vault reference sensibly", () => {
    const finding = {
      control_id: "CTRL-002",
      vault_id_reference: "",
      exact_quote_from_evidence: "",
      tod_conclusion: "Not tested",
      toe_conclusion: "Not tested",
      result: "Not tested",
      preliminary_deficiency: false,
      test_conclusion: "Out of scope for this cycle.",
    };
    // "Not tested" findings render open by default (only "No exception" ones
    // start collapsed), so no click is needed to see the body.
    renderWithClient(<FindingsBoard session={sessionWithFindings([finding])} />);

    expect(screen.getByText(/No vault reference — control was not tested/)).toBeInTheDocument();
    expect(screen.queryByText(/Vault ID:/)).not.toBeInTheDocument();
  });

  it("labels legacy severity as 'legacy rating' for old sessions", () => {
    const finding = {
      control_id: "CTRL-003",
      vault_id_reference: "vault-3",
      exact_quote_from_evidence: "quote",
      tod_conclusion: "Ineffective",
      toe_conclusion: "Ineffective",
      result: "Exception",
      preliminary_deficiency: true,
      test_conclusion: "Migrated from a pre-split session.",
      legacy_severity: "Significant Deficiency",
    };
    renderWithClient(<FindingsBoard session={sessionWithFindings([finding])} />);

    expect(screen.getByText(/legacy rating: Significant Deficiency/)).toBeInTheDocument();
    expect(screen.queryByText(/^severity$/i)).not.toBeInTheDocument();
  });

  it("summarises counts by result", () => {
    const findings = [
      { control_id: "A", tod_conclusion: "Effective", toe_conclusion: "Effective", result: "No exception", test_conclusion: "x" },
      { control_id: "B", tod_conclusion: "Ineffective", toe_conclusion: "Ineffective", result: "Exception", preliminary_deficiency: true, test_conclusion: "y" },
      { control_id: "C", tod_conclusion: "Not tested", toe_conclusion: "Not tested", result: "Not tested", test_conclusion: "z" },
    ];
    renderWithClient(<FindingsBoard session={sessionWithFindings(findings)} />);

    expect(screen.getByText(/1 × No exception/)).toBeInTheDocument();
    expect(screen.getByText(/1 × Exception/)).toBeInTheDocument();
    expect(screen.getByText(/1 × Not tested/)).toBeInTheDocument();
  });
  it("counts ToE not tested separately so a clean result can't hide it", () => {
    const base = {
      exact_quote_from_evidence: "",
      vault_id_reference: "",
      test_conclusion: "x",
      preliminary_deficiency: false,
    };
    renderWithClient(
      <FindingsBoard
        session={sessionWithFindings([
          { ...base, control_id: "C1", tod_conclusion: "Effective", toe_conclusion: "Not tested", result: "No exception" },
          { ...base, control_id: "C2", tod_conclusion: "Effective", toe_conclusion: "Effective", result: "No exception" },
          { ...base, control_id: "C3", tod_conclusion: "Not tested", toe_conclusion: "Not tested", result: "Not tested" },
          { ...base, control_id: "C4", tod_conclusion: "Not tested", toe_conclusion: "Effective", result: "No exception" },
        ])}
      />
    );
    const stat = screen.getByText("ToE not tested").parentElement!;
    expect(stat).toHaveTextContent("2");
    const designOnly = "No exception (design only; operation not tested)";
    expect(screen.getByRole("button", { name: /^C1/ })).toHaveTextContent(designOnly);
    expect(screen.getByRole("button", { name: /^C2/ })).not.toHaveTextContent("design only");
    expect(screen.getByText(`1 × ${designOnly}`)).toBeInTheDocument();
    const operationOnly = "No exception (operation only; design not tested)";
    expect(screen.getByRole("button", { name: /^C4/ })).toHaveTextContent(operationOnly);
    expect(screen.getByText(`1 × ${operationOnly}`)).toBeInTheDocument();
    expect(screen.getByText("1 × No exception")).toBeInTheDocument();
  });

  it("displays effective conclusions in badge and summary counters when challenged", () => {
    const finding = {
      control_id: "CTRL-010",
      vault_id_reference: "vault-10",
      exact_quote_from_evidence: "quote",
      tod_conclusion: "Effective",
      toe_conclusion: "Effective",
      result: "No exception",
      preliminary_deficiency: false,
      test_conclusion: "Draft said effective.",
    };
    const session = makeSession({
      status: "WAITING_HUMAN_GATE_2",
      phase: 2,
      working_papers: { theme: "IAM review", findings: [finding] },
      effective: {
        decisions_required: true,
        deficiency_scale: null,
        findings: [
          {
            control_id: "CTRL-010",
            key_control: true,
            draft: {
              tod_conclusion: "Effective",
              toe_conclusion: "Effective",
              result: "No exception",
              preliminary_deficiency: false,
            },
            effective: {
              tod_conclusion: "Effective",
              toe_conclusion: "Not tested",
              result: "Not tested",
              preliminary_deficiency: false,
            },
            review_status: "challenged",
            review: null,
            scope_limitation: null,
            differs_from_draft: true,
            review_required_for_gate_2: true,
          },
        ],
        deficiencies: [],
        engagement_conclusion: null,
        missing_for_gate: {},
        reviewer_change_rate: {
          subjects_decided: 1,
          subjects_changed: 1,
          rate: 1,
          published: false,
        },
        stale_decision_ids: [],
        superseded_decision_ids: [],
      },
    });

    renderWithClient(<FindingsBoard session={session} />);

    expect(screen.getByText(/1 × Not tested/)).toBeInTheDocument();
    expect(screen.queryByText(/1 × No exception/)).not.toBeInTheDocument();
    expect(screen.getByText("ToE not tested").parentElement!).toHaveTextContent("1");
    expect(screen.getByText("AI draft: No exception")).toBeInTheDocument();
    const toggle = screen.getByRole("button", { name: /CTRL-010/i });
    expect(toggle).toHaveAttribute("type", "button");
    expect(toggle).toHaveAttribute("aria-expanded", "true");
  });

  it("does not open or collapse a card when a poll changes its result", () => {
    const client = newTestQueryClient();
    const finding = (result: string) => ({ control_id: "CTRL-001", result, test_conclusion: "x" });
    const card = () => screen.getByRole("button", { name: /CTRL-001/ });
    const { rerender } = renderWithClient(
      <FindingsBoard session={sessionWithFindings([finding("Exception")])} />,
      client
    );
    expect(card()).toHaveAttribute("aria-expanded", "true");
    rerender(
      <QueryClientProvider client={client}>
        <FindingsBoard session={sessionWithFindings([finding("No exception")])} />
      </QueryClientProvider>
    );
    expect(card()).toHaveAttribute("aria-expanded", "true");
  });
});
