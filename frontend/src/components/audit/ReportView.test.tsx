import { describe, expect, it, vi } from "vitest";
import { screen } from "@testing-library/react";
import {
  makeDecision,
  makeDeficiencyView,
  makeEffective,
  makeFindingView,
  makeSession,
  renderWithClient,
} from "@/test/testUtils";
import { ReportView } from "./ReportView";

vi.mock("@/api/client", async () => {
  const actual = await vi.importActual<typeof import("@/api/client")>("@/api/client");
  return {
    ...actual,
    api: { ...actual.api, evidence: { verify: vi.fn() } },
  };
});

describe("ReportView", () => {
  it("renders the deficiency evaluation section as a draft for Gate 3", () => {
    const session = makeSession({
      status: "WAITING_HUMAN_GATE_3",
      phase: 3,
      final_report: {
        executive_summary: "Overall the control environment is reasonably designed.",
        detailed_report: "Details.",
        compliance_tone_approved: true,
        deficiency_scale: "ICFR deficiency scale",
        deficiency_evaluations: [
          {
            deficiency_id: "DEF-01",
            title: "IAM access review not evidenced quarterly",
            related_findings: ["CTRL-004"],
            related_risks: ["RISK-002"],
            compensating_controls: "None identified.",
            likelihood: "Medium",
            magnitude: "High",
            classification: "Significant Deficiency",
            rationale: "One quarter of the review was not performed.",
          },
        ],
      },
    });

    renderWithClient(<ReportView session={session} />);

    expect(screen.getByText(/Deficiency evaluation \(draft for Gate 3\)/)).toBeInTheDocument();
    expect(screen.getByText("DEF-01")).toBeInTheDocument();
    expect(screen.getByText(/IAM access review not evidenced quarterly/)).toBeInTheDocument();
    expect(screen.getByText("Significant Deficiency")).toBeInTheDocument();
    expect(screen.getByText(/One quarter of the review was not performed/)).toBeInTheDocument();
    expect(screen.getByText(/reviewer's classification/)).toBeInTheDocument();
  });

  it("shows the IIA 15.1 self-review disclosure only when self-review is on", () => {
    const reason = "Sole practitioner; no other qualified reviewer is available.";
    const { unmount } = renderWithClient(
      <ReportView session={makeSession({ final_report: { executive_summary: "Summary." } })} />
    );
    expect(screen.queryByText(/Self-Review Disclosure/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/IIA 15\.1/)).not.toBeInTheDocument();
    unmount();

    renderWithClient(
      <ReportView
        session={makeSession({
          final_report: { executive_summary: "Summary." },
          self_review: true,
          self_review_reason: reason,
        })}
      />
    );
    expect(screen.getByText("Self-Review Disclosure (IIA 15.1)")).toBeInTheDocument();
    expect(
      screen.getByText(
        "Self-review mode was enabled when this audit was created, allowing " +
          "the preparer to review and approve work and the same person to " +
          `approve Gates 2 and 3. Reason recorded at creation: ${reason}. ` +
          "This is disclosed under IIA Global Internal Audit Standards 15.1."
      )
    ).toBeInTheDocument();
  });

  it("asks for a scope limitation on a control tested for design or operation only", () => {
    const view = (control_id: string, toe_conclusion: string, tod_conclusion = "Effective") => {
      const conclusions = {
        tod_conclusion,
        toe_conclusion,
        result: "No exception",
        preliminary_deficiency: false,
      };
      return makeFindingView({ control_id, draft: conclusions, effective: conclusions });
    };
    const session = makeSession({
      status: "WAITING_HUMAN_GATE_3",
      phase: 3,
      final_report: { executive_summary: "Summary." },
      effective: makeEffective({
        findings: [
          view("CTRL-01", "Not tested"),
          view("CTRL-02", "Effective"),
          view("CTRL-03", "Effective", "Not tested"),
        ],
      }),
    });
    renderWithClient(<ReportView session={session} />);
    expect(document.getElementById("decision-finding-CTRL-01")).toBeInTheDocument();
    expect(document.getElementById("decision-finding-CTRL-02")).not.toBeInTheDocument();
    expect(document.getElementById("decision-finding-CTRL-03")).toBeInTheDocument();
    expect(screen.getAllByRole("button", { name: /record scope limitation/i })).toHaveLength(2);
  });

  it("renders nothing about deficiencies when there are none", () => {
    const session = makeSession({
      status: "WAITING_HUMAN_GATE_3",
      phase: 3,
      final_report: {
        executive_summary: "Summary.",
        detailed_report: "",
        compliance_tone_approved: true,
        deficiency_evaluations: [],
      },
    });
    renderWithClient(<ReportView session={session} />);
    expect(screen.queryByText(/Deficiency evaluation/)).not.toBeInTheDocument();
  });

  it("shows the conclusion of record once a deficiency is reclassified", () => {
    const session = makeSession({
      status: "COMPLETED",
      phase: 3,
      final_report: {
        executive_summary: "Summary.",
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
      effective: makeEffective({
        deficiencies: [
          makeDeficiencyView({
            effective: {
              classification: "Control Deficiency",
              likelihood: "Low",
              magnitude: "Medium",
            },
            classification_source: "reviewer",
            classification_decision: makeDecision({ decision_type: "classify" }),
            differs_from_draft: true,
          }),
        ],
      }),
    });
    renderWithClient(<ReportView session={session} />);

    const header = screen.getByText("DEF-01").parentElement!;
    expect(header).toHaveTextContent("Control Deficiency");
    expect(header).not.toHaveTextContent("Significant Deficiency");
    expect(header).not.toHaveTextContent("AI draft");
    expect(screen.getByText(/^AI draft: Significant Deficiency/)).toBeInTheDocument();
    expect(screen.getByText("Deficiency evaluation")).toBeInTheDocument();
    expect(screen.queryByText(/draft for Gate 3/)).not.toBeInTheDocument();
  });

  it("labels an unreviewed classification as the AI draft", () => {
    const session = makeSession({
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
    });
    renderWithClient(<ReportView session={session} />);
    expect(screen.getByText("DEF-01").parentElement).toHaveTextContent(
      /AI draft\s*Significant Deficiency/
    );
  });
});
