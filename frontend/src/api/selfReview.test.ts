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
    expect(selfReviewReasonProblem("\u3164")).toMatch(/invisible or control/);
    expect(selfReviewReasonProblem("Solo\u115fauditor")).toMatch(/invisible or control/);
    expect(selfReviewReasonProblem("Solo\u1160auditor")).toMatch(/invisible or control/);
    expect(selfReviewReasonProblem("Solo\uffa0auditor")).toMatch(/invisible or control/);
  });

  it("rejects a reason over the limit", () => {
    expect(selfReviewReasonProblem("x".repeat(MAX_SELF_REVIEW_REASON + 1))).toMatch(/at most/);
  });
});

describe("selfReviewDisclosure", () => {
  it("states the mode, the reason and IIA 15.1", () => {
    const text = selfReviewDisclosure("  Sole\n practitioner.  ");
    expect(text).toBe(
      "Self-review mode was enabled when this audit was created, allowing " +
        "the preparer to review and approve work and the same person to " +
        "approve Gates 2 and 3. Reason recorded at creation: " +
        "Sole practitioner.. This is disclosed under IIA Global " +
        "Internal Audit Standards 15.1."
    );
  });

  it("handles a missing reason defensively", () => {
    expect(selfReviewDisclosure("   ")).toContain("(not recorded)");
  });
});
