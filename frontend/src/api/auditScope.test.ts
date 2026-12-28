import { describe, expect, it } from "vitest";
import {
  accountIdProblem,
  auditPeriodProblem,
  availableTools,
  maskTermsProblem,
  parseMaskTerms,
  parseRegions,
  regionsProblem,
} from "./auditScope";

const terms = (count: number) => Array.from({ length: count }, (_, i) => `term ${i}`);
const regions = (count: number) => Array.from({ length: count }, (_, i) => `eu-west-${i}`);

describe("auditScope", () => {
  it("limits the period, counted without the spaces around it", () => {
    expect(auditPeriodProblem(` ${"😀".repeat(200)} `)).toBeNull();
    expect(auditPeriodProblem("x".repeat(201))).toMatch(/at most 200 characters; there are 201/i);
  });

  it("reads one term per line, without blanks and repeats", () => {
    expect(parseMaskTerms(" Acme, Inc. \n\nacme, inc.\r\nZeus")).toEqual(["Acme, Inc.", "Zeus"]);
  });

  it("limits the number and length of terms", () => {
    expect(maskTermsProblem(terms(50))).toBeNull();
    expect(maskTermsProblem(terms(51))).toMatch(/at most 50/i);
    expect(maskTermsProblem(["😀".repeat(200)])).toBeNull();
    expect(maskTermsProblem(["ok", "x".repeat(201)])).toMatch(/^Term 2 is longer than 200/);
  });

  it("reads regions between commas, spaces or lines", () => {
    expect(parseRegions(" US-East-1, eu-west-1\nus-east-1 ")).toEqual(["us-east-1", "eu-west-1"]);
  });

  it("checks region names and their number", () => {
    expect(regionsProblem(["us-gov-west-1", "cn-north-1", "eusc-de-east-1"])).toBeNull();
    expect(regionsProblem(["us-east-1", "us-east"])).toMatch(/"us-east" is not an AWS region/);
    for (const bad of ["euscx-de-east-1", "usa-east-1"]) {
      expect(regionsProblem([bad])).toMatch(/is not an AWS region/);
    }
    expect(regionsProblem(regions(20))).toBeNull();
    expect(regionsProblem(regions(21))).toMatch(/at most 20/i);
  });

  it("checks the account ID without quoting it", () => {
    for (const ok of ["", " 123456789012 ", "1234-5678-9012"]) {
      expect(accountIdProblem(ok)).toBeNull();
    }
    for (const bad of ["98765432109", "9876543210987", "987654-321098", "98765432109x"]) {
      expect(accountIdProblem(bad)).toMatch(/has 12 digits/);
      expect(accountIdProblem(bad)).not.toContain(bad);
    }
  });

  it("tells a server without tool limits from one with none available", () => {
    expect(availableTools(undefined)).toBeNull();
    expect(availableTools({ demo_mode: false })).toBeNull();
    expect(availableTools({ demo_mode: false, available_tools: [] })).toEqual([]);
    const tool = { id: "a", label: "A", source_type: "aws", regional: true };
    expect(
      availableTools({ demo_mode: false, available_tools: [null, tool, { id: 1 }] as never })
    ).toEqual([tool]);
  });
});
