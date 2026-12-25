import { expect, it, vi } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { api } from "@/api/client";
import { makeDecision, makeEffective, makeSession, renderWithClient } from "@/test/testUtils";
import { ReviewerIdentityProvider } from "@/hooks/ReviewerIdentityProvider";
import { EngagementConclusion } from "./EngagementConclusion";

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

function renderAtGate3(engagement_conclusion: ReturnType<typeof makeDecision> | null) {
  renderWithClient(
    <ReviewerIdentityProvider>
      <EngagementConclusion
        session={makeSession({
          status: "WAITING_HUMAN_GATE_3",
          effective: makeEffective({ engagement_conclusion }),
        })}
      />
    </ReviewerIdentityProvider>
  );
}

it("preselects no conclusion and needs one to be chosen", async () => {
  const record = vi.mocked(api, { deep: true }).sessions.decisions.record;
  const user = userEvent.setup();
  renderAtGate3(null);
  await user.click(screen.getByRole("button", { name: /record engagement/i }));
  await user.type(screen.getByPlaceholderText("Your name / ID"), "S. Chen");
  await user.type(screen.getByPlaceholderText(/^rationale/i), "One gap.");
  const submit = screen.getByRole("button", { name: "Record conclusion" });
  expect(screen.getByLabelText("Conclusion")).toHaveValue("");
  expect(submit).toBeDisabled();

  await user.selectOptions(screen.getByLabelText("Conclusion"), "Needs improvement");
  await user.click(submit);
  await waitFor(() =>
    expect(record).toHaveBeenCalledWith(
      "s1",
      expect.objectContaining({ values: { conclusion: "Needs improvement" } })
    )
  );
});

it("starts a correction from the recorded conclusion", async () => {
  const user = userEvent.setup();
  renderAtGate3(makeDecision({ values: { conclusion: "Unsatisfactory" } }));
  await user.click(screen.getByRole("button", { name: /change engagement/i }));
  expect(screen.getByLabelText("Conclusion")).toHaveValue("Unsatisfactory");
});
