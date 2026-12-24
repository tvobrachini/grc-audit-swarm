import { describe, expect, it } from "vitest";
import { screen, within } from "@testing-library/react";
import {
  makeDecision,
  makeDeficiencyView,
  makeEffective,
  makeFindingView,
  makeSession,
  renderWithClient,
} from "@/test/testUtils";
import { DeficiencyDecisions } from "./DeficiencyDecisions";
import { EngagementConclusion } from "./EngagementConclusion";
import { FindingDecisions } from "./FindingDecisions";

describe("saved decisions can be read back", () => {
  it("shows a challenge's rationale and changed conclusion beside the finding", () => {
    const effective = makeEffective({
      findings: [
        makeFindingView({
          review_status: "challenged",
          review: makeDecision({
            decision_type: "challenge",
            rationale: "The sample covers one quarter only.",
            values: { tod_conclusion: "Not tested" },
          }),
        }),
      ],
    });
    renderWithClient(
      <FindingDecisions
        session={makeSession({ status: "WAITING_HUMAN_GATE_2", phase: 2, effective })}
        controlId="CTRL-001"
      />
    );
    const saved = within(screen.getByRole("group", { name: "Recorded challenge" }));
    expect(saved.getByText("The sample covers one quarter only.")).toBeInTheDocument();
    expect(saved.getByText("ToD conclusion:").parentElement).toHaveTextContent("Not tested");
    expect(saved.getByText(/M\. Alvarez/)).toBeInTheDocument();
  });

  it("shows nothing extra for a plain sign-off", () => {
    const effective = makeEffective({
      findings: [makeFindingView({ review_status: "signed_off", review: makeDecision() })],
    });
    renderWithClient(
      <FindingDecisions session={makeSession({ effective })} controlId="CTRL-001" />
    );
    expect(screen.queryByRole("group")).not.toBeInTheDocument();
  });

  it("shows the classification rationale and the write-up on a completed audit", () => {
    const effective = makeEffective({
      deficiencies: [
        makeDeficiencyView({
          classification_source: "reviewer",
          classification_decision: makeDecision({
            decision_type: "classify",
            rationale: "Compensating control confirmed.",
            values: { classification: "Control Deficiency" },
          }),
          writeup: makeDecision({
            decision_id: "d2",
            decision_type: "writeup",
            values: { criteria: "Policy 4.2 requires MFA.", cause: "No onboarding check." },
          }),
        }),
      ],
    });
    renderWithClient(
      <DeficiencyDecisions
        session={makeSession({ status: "COMPLETED", phase: 3, effective })}
        deficiencyId="DEF-01"
      />
    );
    expect(screen.getByText("Compensating control confirmed.")).toBeInTheDocument();
    const writeup = within(screen.getByRole("group", { name: "Recorded write-up" }));
    expect(writeup.getByText("Policy 4.2 requires MFA.")).toBeInTheDocument();
    expect(writeup.getByText("No onboarding check.")).toBeInTheDocument();
  });

  it("shows the engagement conclusion's rationale", () => {
    const effective = makeEffective({
      engagement_conclusion: makeDecision({
        decision_type: "engagement_conclusion",
        rationale: "One significant deficiency remains open.",
        values: { conclusion: "Needs improvement" },
      }),
    });
    renderWithClient(
      <EngagementConclusion session={makeSession({ status: "COMPLETED", phase: 3, effective })} />
    );
    expect(screen.getByText("One significant deficiency remains open.")).toBeInTheDocument();
  });
});
