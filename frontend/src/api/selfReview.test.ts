import { describe, expect, it } from "vitest";
import {
  MAX_SELF_REVIEW_REASON,
  selfReviewDisclosure,
  selfReviewReasonProblem,
} from "./selfReview";

describe("selfReviewReasonProblem", () => {
  it("accepts a written reason", () => {
    expect(selfReviewReasonProblem("Sole practitioner; no other reviewer.")).toBeNull();
  });

  it.each(["", "   ", "\t\n", "...", "?!"])("rejects %j", (reason) => {
    expect(selfReviewReasonProblem(reason)).not.toBeNull();
  });

  it("rejects invisible and control characters", () => {
    expect(selfReviewReasonProblem("Solo auditor\u200b")).toMatch(/invisible or control/);
    expect(selfReviewReasonProblem("Solo\u0000")).toMatch(/invisible or control/);
  });

  it("rejects a reason over the limit", () => {
    expect(selfReviewReasonProblem("x".repeat(MAX_SELF_REVIEW_REASON + 1))).toMatch(/at most/);
  });
});

describe("selfReviewDisclosure", () => {
  it("states the same-person fact, the reason and IIA 15.1", () => {
    const text = selfReviewDisclosure("  Sole\n practitioner.  ");
    expect(text).toContain("preparer and approver were the same person");
    expect(text).toContain("Reason recorded at creation: Sole practitioner.");
    expect(text).toContain("15.1");
  });

  it("handles a missing reason defensively", () => {
    expect(selfReviewDisclosure("   ")).toContain("(not recorded)");
  });
});
