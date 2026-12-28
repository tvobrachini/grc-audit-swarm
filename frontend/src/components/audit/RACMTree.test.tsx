import { expect, it } from "vitest";
import { fireEvent, screen } from "@testing-library/react";
import { RACMTree } from "./RACMTree";
import { makeSession, renderWithClient } from "@/test/testUtils";

const basis = "at least 95% of IAM users must have MFA";

it.each([
  [{ max_failed_percent: 5, measure: "iam_users_without_mfa", basis }, /^At most 5% of all IAM users may be without MFA$/],
  [{ max_failed_count: 2, measure: "public_s3_buckets", basis }, /^At most 2 of all S3 buckets may be public$/],
  [undefined, null],
])("shows the tolerance of a control with its basis", (tolerance, text) => {
  const control = {
    control_id: "CTRL-01",
    description: "Users have MFA",
    testing_procedures: { test_of_design: [], test_of_effectiveness: [] },
    tolerance,
  };
  const risk = { risk_id: "R1", description: "Access", regulatory_mapping: [], controls: [control] };
  renderWithClient(<RACMTree session={makeSession({ racm_plan: { risks: [risk] } })} />);
  fireEvent.click(screen.getByRole("button", { name: /CTRL-01/ }));
  expect(screen.queryByText(/Not checked yet/)).not.toBeInTheDocument();
  if (text) {
    expect(screen.getByText(text)).toBeVisible();
    expect(screen.getByText(`"${basis}"`)).toBeVisible();
  } else expect(screen.queryByText(/Tolerance/)).not.toBeInTheDocument();
});

it.each(["QA_REJECTED_PHASE_1", "ERROR_PHASE_1"])("marks a tolerance as not checked at %s", (status) => {
  const tolerance = { max_failed_percent: 5, measure: "iam_users_without_mfa", basis };
  const testing_procedures = { test_of_design: [], test_of_effectiveness: [] };
  const control = { control_id: "CTRL-01", description: "MFA", testing_procedures, tolerance };
  const risk = { risk_id: "R1", description: "Access", regulatory_mapping: [], controls: [control] };
  renderWithClient(<RACMTree session={makeSession({ status, racm_plan: { risks: [risk] } })} />);
  fireEvent.click(screen.getByRole("button", { name: /CTRL-01/ }));
  expect(screen.getByText(/^Not checked yet/)).toBeVisible();
});
