import { describe, expect, it, vi } from "vitest";
import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClientProvider } from "@tanstack/react-query";
import {
  makeEffective,
  makeFindingView,
  makeSession,
  newTestQueryClient,
  renderWithClient,
} from "@/test/testUtils";
import { api } from "@/api/client";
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

  const passed = {
    control_id: "CTRL-001",
    vault_id_reference: "vault-1",
    exact_quote_from_evidence: '"MFA_Enabled": "Yes"',
    tod_conclusion: "Effective",
    toe_conclusion: "Not tested",
    result: "No exception",
    test_conclusion: "Every user has MFA.",
  };

  it.each([
    ["partial", "Partial collection: some reads failed"],
    ["failed", "Failed collection: nothing usable was read"],
    ["complete", null],
    [undefined, null],
  ])("shows a %s collection while the card is collapsed", async (collection_status, badge) => {
    vi.mocked(api.evidence.verify).mockResolvedValueOnce({
      vault_id: "v1",
      verified: true,
      collection_status,
    });
    const user = userEvent.setup();
    renderWithClient(<FindingsBoard session={sessionWithFindings([passed])} />);
    const card = screen.getByRole("button", { name: /CTRL-001/ });
    expect(card).toHaveAttribute("aria-expanded", "false");
    if (badge) expect(await within(card).findByText(badge)).toBeVisible();
    await user.click(card);
    expect(await screen.findByText("Quote verified in vault")).toBeInTheDocument();
    if (!badge) expect(screen.queryByText(/collection/)).not.toBeInTheDocument();
  });

  it.each([
    ["No exception", true],
    ["Exception", false],
  ])("says what else fails in the check that a %s quotes", async (result, shown) => {
    vi.mocked(api.evidence.verify).mockResolvedValueOnce({
      vault_id: "v1",
      verified: true,
      collection_status: "partial",
      quoted_check_failures: "3 findings with the status FAIL",
    });
    renderWithClient(<FindingsBoard session={sessionWithFindings([{ ...passed, result }])} />);
    const card = screen.getByRole("button", { name: /CTRL-001/ });
    expect(await within(card).findByText(/^Partial collection/)).toBeVisible();
    const text = "The check quoted here also has 3 findings with the status FAIL in this scan";
    if (shown) expect(within(card).getByText(text)).toHaveClass("text-amber-400");
    else expect(screen.queryByText(text)).not.toBeInTheDocument();
  });

  it.each([
    ["No exception", true],
    ["Exception", false],
  ])("says what else fails in the record of a collapsed %s", async (result, shown) => {
    vi.mocked(api.evidence.verify).mockResolvedValueOnce({
      vault_id: "v1",
      verified: true,
      collection_status: "partial",
      failing_members: "1 user without MFA",
    });
    renderWithClient(<FindingsBoard session={sessionWithFindings([{ ...passed, result }])} />);
    const card = screen.getByRole("button", { name: /CTRL-001/ });
    expect(await within(card).findByText(/^Partial collection/)).toBeVisible();
    const text = "The cited record also shows 1 user without MFA";
    if (shown) expect(within(card).getByText(text)).toBeVisible();
    else expect(screen.queryByText(text)).not.toBeInTheDocument();
  });

  it.each([
    ["No exception", true],
    ["Exception", false],
  ])("says quietly that failures were not counted for a %s", async (result, shown) => {
    vi.mocked(api.evidence.verify).mockResolvedValueOnce({
      vault_id: "v1",
      verified: true,
      collection_status: "partial",
      failures_not_counted: true,
    });
    renderWithClient(<FindingsBoard session={sessionWithFindings([{ ...passed, result }])} />);
    const card = screen.getByRole("button", { name: /CTRL-001/ });
    expect(await within(card).findByText(/^Partial collection/)).toHaveClass("text-amber-400");
    const text = "Failures in the record were not counted";
    if (shown) expect(within(card).getByText(text)).not.toHaveClass("text-amber-400");
    else expect(screen.queryByText(text)).not.toBeInTheDocument();
  });

  it("shows the collection of a finding without a quote", async () => {
    vi.mocked(api.evidence.verify).mockResolvedValueOnce({
      vault_id: "v1",
      verified: false,
      collection_status: "failed",
    });
    const finding = {
      ...passed,
      exact_quote_from_evidence: "",
      tod_conclusion: "Not tested",
      result: "Not tested",
    };
    renderWithClient(<FindingsBoard session={sessionWithFindings([finding])} />);
    expect(await screen.findByText(/^Failed collection/)).toBeVisible();
    expect(screen.queryByText("Quote not verified")).not.toBeInTheDocument();
  });

  it("says in the collapsed header that the evidence could not be checked", async () => {
    vi.mocked(api.evidence.verify).mockRejectedValueOnce(new Error("offline"));
    renderWithClient(<FindingsBoard session={sessionWithFindings([passed])} />);
    const card = screen.getByRole("button", { name: /CTRL-001/ });
    expect(await within(card).findByText("Evidence could not be checked")).toBeVisible();
    expect(card).toHaveAttribute("aria-expanded", "false");
  });

  it.each([
    ["No exception", true],
    ["Not tested", false],
  ])("warns that the evidence does not support a pass (%s of record: %s)", async (result, warns) => {
    vi.mocked(api.evidence.verify).mockResolvedValueOnce({
      vault_id: "v1",
      verified: true,
      collection_status: "partial",
      pass_objection: "cites a record whose collection was partial",
    });
    const user = userEvent.setup();
    const view = makeFindingView({ control_id: "CTRL-001" });
    const session = {
      ...sessionWithFindings([passed]),
      effective: makeEffective({
        findings: [{ ...view, effective: { ...view.effective, result } }],
      }),
    };
    renderWithClient(<FindingsBoard session={session} />);
    const card = screen.getByRole("button", { name: /CTRL-001/ });
    expect(await within(card).findByText(/^Partial collection/)).toBeVisible();
    const warning = 'Evidence does not support "No exception"';
    if (!warns) {
      expect(screen.queryByText(warning)).not.toBeInTheDocument();
      return;
    }
    expect(within(card).getByText(warning)).toBeVisible();
    await user.click(card);
    expect(
      screen.getByText('The "No exception" cites a record whose collection was partial.')
    ).toBeVisible();
  });

  it.each(["No exception", "Exception"])(
    "shows counted failures with the limit in the header (%s of record)",
    (result) => {
      const text = "2 of 20 failures, more than the limit of 5%";
      const view = makeFindingView({ control_id: "CTRL-001", counted_failures: text });
      const session = {
        ...sessionWithFindings([{ ...passed, exceptions_noted: 2 }]),
        effective: makeEffective({
          findings: [{ ...view, effective: { ...view.effective, result } }],
        }),
      };
      renderWithClient(<FindingsBoard session={session} />);
      const card = screen.getByRole("button", { name: /CTRL-001/ });
      expect(within(card).getByText(text)).toBeVisible();
    }
  );

  it("shows the untested part and the evidence warnings of a pass together", async () => {
    vi.mocked(api.evidence.verify).mockResolvedValueOnce({
      vault_id: "v1",
      verified: true,
      collection_status: "partial",
      pass_objection: "cites a record whose collection was partial",
    });
    const designOnly = { ...passed, tod_conclusion: "Effective", toe_conclusion: "Not tested" };
    renderWithClient(<FindingsBoard session={sessionWithFindings([designOnly])} />);
    const card = screen.getByRole("button", { name: /CTRL-001/ });
    expect(await within(card).findByText(/^Partial collection/)).toBeVisible();
    expect(within(card).getByText('Evidence does not support "No exception"')).toBeVisible();
    expect(
      within(card).getByText("No exception (design only; operation not tested)")
    ).toBeVisible();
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

  it.each([
    ["not an object", "corrupt" as unknown as Record<string, unknown>],
    ["a string findings field", { findings: "not a list" }],
    ["an object findings field", { findings: { bad: true } }],
    ["null and primitive finding entries", { findings: [null, "bad", { control_id: 123 }] }],
  ])("does not crash when working_papers has %s", (_, working_papers) => {
    renderWithClient(
      <FindingsBoard
        session={makeSession({
          status: "WAITING_HUMAN_GATE_2",
          phase: 2,
          working_papers,
        })}
      />
    );
    expect(screen.getByRole("alert")).toHaveTextContent("The working papers cannot be read.");
  });

  it("warns when a finding with a valid control ID has damaged fields", () => {
    const damaged = {
      theme: { bad: true },
      findings: [
        {
          control_id: "CTRL-001",
          vault_id_reference: { bad: true },
          exact_quote_from_evidence: { bad: true },
          test_conclusion: { bad: true },
          tod_conclusion: { bad: true },
          toe_conclusion: { bad: true },
          toe_basis: { bad: true },
          items_tested: { bad: true },
          exceptions_noted: { bad: true },
          result: { bad: true },
          preliminary_deficiency: { bad: true },
          legacy_severity: { bad: true },
        },
      ],
    };
    renderWithClient(
      <FindingsBoard
        session={makeSession({
          status: "WAITING_HUMAN_GATE_2",
          phase: 2,
          working_papers: damaged,
        })}
      />
    );
    expect(screen.getByRole("button", { name: /CTRL-001/ })).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent(
      "Some working paper fields could not be read."
    );
  });

  it("renders readable findings and warns when another entry or field is damaged", () => {
    const damaged = {
      theme: { bad: true },
      findings: [
        {
          control_id: "CTRL-001",
          vault_id_reference: { bad: true },
          exact_quote_from_evidence: { bad: true },
          test_conclusion: { bad: true },
          tod_conclusion: { bad: true },
          toe_conclusion: { bad: true },
          toe_basis: { bad: true },
          items_tested: { bad: true },
          exceptions_noted: { bad: true },
          result: { bad: true },
          legacy_severity: { bad: true },
        },
        null,
      ],
    };
    renderWithClient(
      <FindingsBoard
        session={makeSession({
          status: "WAITING_HUMAN_GATE_2",
          phase: 2,
          working_papers: damaged,
        })}
      />
    );
    expect(screen.getByRole("button", { name: /CTRL-001/ })).toBeInTheDocument();
    expect(screen.getByText("Some working paper entries could not be read.")).toBeInTheDocument();
  });
});
