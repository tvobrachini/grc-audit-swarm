import { beforeEach, describe, expect, it, vi } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClientProvider } from "@tanstack/react-query";
import { api, setReviewerToken, type SessionDetail } from "@/api/client";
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
        decisions: { record: vi.fn() },
      },
      evidence: { verify: vi.fn() },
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
  mockedApi.evidence.verify.mockReset();
  mockedApi.evidence.verify.mockResolvedValue({ vault_id: "v", verified: true });
  Element.prototype.scrollIntoView = vi.fn();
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

describe("MiddlePanel: fieldwork and plan behind the report", () => {
  const conclusions = {
    tod_conclusion: "Effective",
    toe_conclusion: "Effective",
    result: "No exception",
    preliminary_deficiency: false,
  };
  const paper = (control_id: string) => ({
    ...conclusions,
    control_id,
    vault_id_reference: `vault-${control_id}`,
    exact_quote_from_evidence: `quote for ${control_id}`,
    test_conclusion: "Fine.",
  });
  const GATES: Record<string, string> = {
    qa_override: "QA Override (Fieldwork)",
    gate_approval: "Gate 2 (Fieldwork)",
    return_for_rework: "Return for rework (Fieldwork)",
  };
  const trail = (action: string, extra: object = {}) => ({
    gate: GATES[action],
    human: "T. Lead",
    timestamp: "2026-01-01T00:00:00Z",
    action,
    ...extra,
  });

  function reviewed(overrides: Partial<SessionDetail> = {}): SessionDetail {
    return makeSession({
      status: "WAITING_HUMAN_GATE_3",
      phase: 3,
      racm_plan: {
        risks: [
          { risk_id: "RISK-01", description: "Open buckets", regulatory_mapping: [], controls: [] },
        ],
      },
      working_papers: { findings: [paper("CTRL-001"), paper("CTRL-002")] },
      final_report: { executive_summary: "The summary." },
      effective: makeEffective({
        findings: [
          makeFindingView({
            draft: conclusions,
            effective: conclusions,
            review_status: "challenged",
            review: makeDecision({ decision_type: "challenge", rationale: "Sample too small." }),
          }),
          makeFindingView({ control_id: "CTRL-002", draft: conclusions, effective: conclusions }),
        ],
      }),
      ...overrides,
    });
  }

  it.each(["WAITING_HUMAN_GATE_3", "COMPLETED"])(
    "opens on the report and shows both read-only at %s",
    async (status) => {
      const user = userEvent.setup();
      renderPanel(reviewed({ status }));
      expect(screen.getByText("The summary.")).toBeInTheDocument();
      expect(await screen.findByText(/Every evidence quote verifies/)).toBeInTheDocument();

      screen.getByRole("button", { name: "Report" }).focus();
      await user.tab();
      await user.keyboard("{Enter}");
      expect(screen.getByRole("button", { name: "Fieldwork" })).toHaveAttribute(
        "aria-pressed",
        "true"
      );
      expect(screen.queryByText("The summary.")).not.toBeInTheDocument();
      await user.click(screen.getByRole("button", { name: /CTRL-001/ }));
      expect(screen.getByText(/quote for CTRL-001/)).toBeVisible();
      expect(screen.getByText("Sample too small.")).toBeVisible();
      const forms = /^(re-)?sign off|^challenge|^approve|^return/i;
      expect(screen.queryByRole("button", { name: forms })).not.toBeInTheDocument();

      await user.click(screen.getByRole("button", { name: "Plan" }));
      expect(screen.getByText("Open buckets")).toBeInTheDocument();
      expect(screen.queryByRole("button", { name: forms })).not.toBeInTheDocument();
    }
  );

  it("keeps unsaved text in the report's forms", async () => {
    const user = userEvent.setup();
    renderPanel(reviewed());
    await user.click(screen.getByRole("button", { name: "Record engagement conclusion" }));
    await user.type(screen.getByPlaceholderText("Rationale (required)"), "Half-written");
    await user.click(screen.getByRole("button", { name: "Fieldwork" }));
    expect(screen.queryByDisplayValue("Half-written")).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Report" }));
    expect(screen.getByDisplayValue("Half-written")).toBeVisible();
  });

  it("lists weak evidence above the report and links to the finding", async () => {
    const user = userEvent.setup();
    mockedApi.evidence.verify.mockImplementation((vault_id) =>
      vault_id === "vault-CTRL-001"
        ? Promise.resolve({ vault_id, verified: false })
        : Promise.reject(new Error("offline"))
    );
    const session = reviewed({
      approval_trail: [
        trail("qa_override", {
          artifact_digest: "old",
          reason: "Earlier draft.",
          unverified_controls: "CTRL-009",
        }),
        trail("qa_override", {
          artifact_digest: "now",
          reason: "Seen on screen.",
          unverified_controls: "CTRL-001",
          missing_findings: '["A, B"]',
        }),
        trail("gate_approval", { artifact_digest: "now" }),
      ],
    });
    session.effective!.findings.push(
      makeFindingView({ control_id: "A, B", has_working_paper: false })
    );
    renderPanel(session);

    const summary = within(await screen.findByRole("region", { name: "Weak evidence" }));
    await waitFor(() =>
      expect(summary.getByText(/^Quote missing/)).toHaveTextContent(/now: CTRL-001$/)
    );
    expect(summary.getByText(/^Quote could not be checked/)).toHaveTextContent(/: CTRL-002$/);
    expect(summary.getByText(/^No working paper/)).toHaveTextContent(/: A, B$/);
    expect(summary.getByText(/^Fieldwork accepted by T. Lead/)).toHaveTextContent(
      /after a QA rejection\. T\. Lead's reason: "Seen on screen\."\. Controls: CTRL-001, A, B$/
    );
    expect(summary.queryByText("CTRL-009")).not.toBeInTheDocument();

    await user.click(summary.getAllByRole("link", { name: "CTRL-001" })[0]);
    const card = screen.getByRole("button", { name: /CTRL-001/ });
    expect(card).toHaveFocus();
    expect(card).toHaveAttribute("aria-expanded", "true");
    expect(screen.getByText("Quote not verified")).toBeVisible();
  });

  const CLEAR = /verifies in the vault now|No QA override|no control without/;
  const summary = () => screen.findByRole("region", { name: "Weak evidence" });

  it("lists findings whose evidence was not collected in full", async () => {
    mockedApi.evidence.verify.mockImplementation((vault_id) =>
      Promise.resolve({
        vault_id,
        verified: vault_id === "vault-CTRL-001",
        collection_status: vault_id === "vault-CTRL-001" ? "partial" : "failed",
      })
    );
    const noQuote = {
      ...paper("CTRL-002"),
      result: "Not tested",
      toe_conclusion: "Not tested",
      exact_quote_from_evidence: "",
    };
    renderPanel(reviewed({ working_papers: { findings: [paper("CTRL-001"), noQuote] } }));
    const region = within(await summary());
    expect(region.getByText(/^Some reads behind/)).toHaveTextContent(/failed: CTRL-001$/);
    expect(region.getByText(/^Nothing usable/)).toHaveTextContent(/evidence: CTRL-002$/);
    // An untested control needs no quote.
    expect(region.queryByText(/^Quote missing/)).not.toBeInTheDocument();
  });

  it("lists passes their evidence does not support, and those an override accepted", async () => {
    mockedApi.evidence.verify.mockImplementation((vault_id) =>
      Promise.resolve({
        vault_id,
        verified: true,
        collection_status: "complete",
        pass_objection: "quotes only names or fixed text, which show no tested value",
      })
    );
    const session = reviewed({
      working_papers: {
        findings: ["CTRL-001", "CTRL-002"].map((id) => ({ ...paper(id), result: "No exception" })),
      },
      approval_trail: [
        trail("qa_override", {
          artifact_digest: "now",
          unverified_controls: "CTRL-002",
          unsupported_passes: "CTRL-001",
        }),
        trail("gate_approval", { artifact_digest: "now" }),
      ],
    });
    const view = (control_id: string, result: string) => {
      const v = makeFindingView({ control_id });
      return { ...v, has_working_paper: true, effective: { ...v.effective, result } };
    };
    session.effective!.findings = [
      view("CTRL-001", "No exception"),
      view("CTRL-002", "Not tested"),
    ];
    renderPanel(session);
    const region = within(await summary());
    await waitFor(() =>
      expect(region.getByText(/^Evidence does not support/)).toHaveTextContent(
        /"No exception": CTRL-001$/
      )
    );
    expect(region.getByText(/^Fieldwork accepted by/)).toHaveTextContent(/Controls: CTRL-002$/);
    expect(region.getByText(/^T\. Lead also accepted/)).toHaveTextContent(
      /"No exception" where the evidence check does not accept it: CTRL-001$/
    );
  });

  it.each([
    ["missing", null],
    ["not an object", "corrupt" as unknown as Record<string, unknown>],
    ["malformed", { findings: "not a list" }],
    ["holding a null finding", { findings: [null] }],
    ["holding a non-string control ID", { findings: [{ control_id: 123 }] }],
    [
      "holding a non-string quote",
      { findings: [{ control_id: "CTRL-001", exact_quote_from_evidence: 42 }] },
    ],
  ])("says the evidence was not checked when the papers are %s", async (_, working_papers) => {
    renderPanel(reviewed({ working_papers, effective: makeEffective() }));
    expect(await summary()).toHaveTextContent(
      "The working papers cannot be read, so the evidence was not checked."
    );
    expect(screen.queryByText(CLEAR)).not.toBeInTheDocument();
  });

  it.each([
    ["the plan is missing", { racm_plan: null }],
    ["the plan is not an object", { racm_plan: "corrupt" as unknown as Record<string, unknown> }],
    ["risks is not a list", { racm_plan: { risks: "not a list" } }],
    ["a risk entry is null", { racm_plan: { risks: [null] } }],
    ["controls is not a list", { racm_plan: { risks: [{ controls: "not a list" }] } }],
    ["a control entry is null", { racm_plan: { risks: [{ controls: [null] }] } }],
    [
      "a control ID is not a string",
      { racm_plan: { risks: [{ controls: [{ control_id: 123 }] }] } },
    ],
    [
      "the findings leave out a planned control",
      {
        racm_plan: {
          risks: [
            {
              risk_id: "RISK-01",
              description: "",
              regulatory_mapping: [],
              controls: [{ control_id: "CTRL-003" }],
            },
          ],
        },
      },
    ],
  ])("does not claim every control has a working paper when %s", async (_, overrides) => {
    renderPanel(reviewed(overrides));
    expect(await summary()).toHaveTextContent(
      "Could not check whether every control in the plan has a working paper."
    );
    expect(screen.queryByText(CLEAR)).not.toBeInTheDocument();
  });

  it("does not crash when switching to Fieldwork with damaged working papers", async () => {
    const user = userEvent.setup();
    renderPanel(reviewed({ working_papers: { findings: "not a list" }, effective: makeEffective() }));
    await user.click(screen.getByRole("button", { name: "Fieldwork" }));
    expect(screen.getByText("The working papers cannot be read.")).toBeInTheDocument();
  });

  it.each([
    ["the override", {}, { artifact_digest: "now" }],
    ["the approval", { artifact_digest: "now" }, {}],
  ])("lists an override that cannot be matched: no digest on %s", async (_, override, approval) => {
    renderPanel(
      reviewed({
        approval_trail: [
          trail("qa_override", { reason: "Seen on screen.", ...override }),
          trail("gate_approval", approval),
        ],
      })
    );
    expect(await summary()).toHaveTextContent(
      /accepted by T\. Lead after a QA rejection; it could not be matched to the approved draft\. T\. Lead's reason: "Seen on screen\."\./
    );
    expect(screen.queryByText(CLEAR)).not.toBeInTheDocument();
  });

  it.each([
    ["QA Override (Planning)", { artifact_digest: "now" }],
    ["QA Override (Reporting)", { artifact_digest: "now" }],
    ["QA Override (Planning)", {}],
    ["QA Override (Reporting)", {}],
  ])(
    "ignores an old %s without a digest when listing fieldwork overrides",
    async (gate, approval) => {
      renderPanel(
        reviewed({
          approval_trail: [
            trail("qa_override", { gate, reason: "Other phase accepted." }),
            trail("gate_approval", approval),
          ],
        })
      );
      expect(await screen.findByText(/Every evidence quote verifies/)).toBeInTheDocument();
      expect(screen.queryByRole("region", { name: "Weak evidence" })).not.toBeInTheDocument();
    }
  );

  it("does not say quotes verify when there are none to check", async () => {
    const untested = {
      ...paper("CTRL-001"),
      tod_conclusion: "Not tested",
      toe_conclusion: "Not tested",
      result: "Not tested",
      vault_id_reference: "",
      exact_quote_from_evidence: "",
    };
    renderPanel(reviewed({ working_papers: { findings: [untested] } }));
    expect(
      await screen.findByText(/^No finding has an evidence quote to check\./)
    ).toBeInTheDocument();
    expect(screen.queryByText(/quote verifies/)).not.toBeInTheDocument();
  });

  it("does not warn about an override of a draft that was reworked since", async () => {
    renderPanel(
      reviewed({
        approval_trail: [
          trail("qa_override", { artifact_digest: "draft-1", unverified_controls: "CTRL-001" }),
          trail("return_for_rework", { artifact_digest: "draft-1", notes: "Redo." }),
          trail("gate_approval", { artifact_digest: "draft-2" }),
        ],
      })
    );
    expect(await screen.findByText(/Every evidence quote verifies/)).toBeInTheDocument();
    expect(screen.queryByRole("region", { name: "Weak evidence" })).not.toBeInTheDocument();
  });

  it("shows a Self-review mode badge in the session header only when enabled", () => {
    const show = renderPanel(reviewed({ self_review: false }));
    expect(screen.queryByText("Self-review mode")).not.toBeInTheDocument();

    show(reviewed({ self_review: true, self_review_reason: "Sole practitioner." }));
    const badge = screen.getByText("Self-review mode");
    expect(badge).toBeInTheDocument();
    expect(badge).toHaveAttribute("title", "Self-review mode: Sole practitioner.");
  });
});

describe("MiddlePanel: audit settings", () => {
  const setting = (label: string) => screen.getByText(label).nextElementSibling;

  it("shows the period, limits and account fingerprints, and only counts masked terms", () => {
    renderPanel(
      makeSession({
        audit_period: "FY2026",
        aws_regions: ["us-east-1", "eu-west-1"],
        selected_tools: ["list_public_s3_buckets"],
        mask_terms: ["Acme, Inc.", "Zeus"],
        expected_account_fingerprint: "sha256:aaaaaaaaaaaaaaaa",
        aws_account_fingerprint: "sha256:bbbbbbbbbbbbbbbb",
      })
    );
    expect(setting("Audit period")).toHaveTextContent("FY2026");
    expect(setting("AWS regions")).toHaveTextContent("us-east-1, eu-west-1");
    expect(setting("Tools")).toHaveTextContent("list_public_s3_buckets");
    expect(setting("Masked terms")).toHaveTextContent(/^2$/);
    expect(setting("Expected AWS account")).toHaveTextContent("sha256:aaaaaaaaaaaaaaaa");
    expect(setting("Observed AWS account")).toHaveTextContent("sha256:bbbbbbbbbbbbbbbb");
    expect(screen.queryByText(/Acme/)).not.toBeInTheDocument();
  });

  it("tells an empty setting from one the server does not report", () => {
    const show = renderPanel(
      makeSession({
        audit_period: "",
        aws_regions: [],
        selected_tools: [],
        mask_terms: [],
        expected_account_fingerprint: "",
        aws_account_fingerprint: "",
      })
    );
    expect(setting("Audit period")).toHaveTextContent("Not recorded");
    expect(setting("AWS regions")).toHaveTextContent("Server default");
    expect(setting("Tools")).toHaveTextContent("All");
    expect(setting("Masked terms")).toHaveTextContent("None");
    expect(setting("Expected AWS account")).toHaveTextContent("Not set");
    expect(setting("Observed AWS account")).toHaveTextContent("Not recorded");

    show(makeSession());
    for (const label of ["AWS regions", "Tools", "Masked terms", "Expected AWS account"]) {
      expect(setting(label)).toHaveTextContent("Not recorded");
    }
  });

  it("does not crash on damaged settings", () => {
    renderPanel(
      makeSession({
        audit_period: { from: 1 },
        aws_regions: "us-east-1",
        selected_tools: [{ id: 1 }],
        mask_terms: null,
        expected_account_fingerprint: 5,
      } as never)
    );
    for (const label of ["Audit period", "AWS regions", "Tools", "Expected AWS account"]) {
      expect(setting(label)).toHaveTextContent("Unreadable");
    }
    expect(setting("Masked terms")).toHaveTextContent("Not recorded");
  });

  it("says that an expected account was looked for but not established", () => {
    const check = {
      gate: "AWS account check (Fieldwork)",
      human: "",
      timestamp: "2026-12-01T10:00:00Z",
      action: "aws_account_checked",
      result: "error",
    };
    const audit = (expected: string, trail: unknown[]) =>
      makeSession({
        expected_account_fingerprint: expected,
        aws_account_fingerprint: "",
        approval_trail: trail as never,
      });
    const show = renderPanel(audit("sha256:aaaaaaaaaaaaaaaa", [null, check]));
    expect(setting("Observed AWS account")).toHaveTextContent("Not established");
    show(audit("sha256:aaaaaaaaaaaaaaaa", []));
    expect(setting("Observed AWS account")).toHaveTextContent("Not recorded");
    show(audit("", [check]));
    expect(setting("Observed AWS account")).toHaveTextContent("Not recorded");
  });
});
