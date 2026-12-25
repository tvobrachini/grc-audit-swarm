import { describe, expect, it } from "vitest";
import { screen } from "@testing-library/react";
import type { TrailEntry } from "@/api/client";
import { FindingsBoard } from "./FindingsBoard";
import { RACMTree } from "./RACMTree";
import { makeSession, renderWithClient } from "@/test/testUtils";

const entry = (gate: string, action?: string): TrailEntry => ({
  gate,
  human: "Lea",
  timestamp: "2026-01-01T00:00:00Z",
  action,
});

// After Gate 2 both views state the approval, from the trail and not the phase.
describe.each([
  { View: RACMTree, gate: 1, phase: "Planning" },
  { View: FindingsBoard, gate: 2, phase: "Fieldwork" },
])("approval note of gate $gate", ({ View, gate, phase }) => {
  const approval = entry(`Gate ${gate} (${phase})`, "gate_approval");
  const returned = entry(`Return for rework (${phase})`, "return_for_rework");

  it.each([
    { name: "approved", trail: [approval], approved: true },
    { name: "approved by an old version", trail: [entry(approval.gate)], approved: true },
    { name: "approved again", trail: [approval, returned, approval], approved: true },
    { name: "returned", trail: [approval, returned], approved: false },
    { name: "no entry", trail: [], approved: false },
  ])("$name", ({ trail, approved }) => {
    renderWithClient(
      <View
        session={makeSession({ status: "COMPLETED", phase: 3, approval_trail: trail })}
      />
    );
    const text = approved
      ? `Approved at Gate ${gate}.`
      : `No approval in force at Gate ${gate}.`;
    expect(screen.getByText(text)).toBeInTheDocument();
  });
});
