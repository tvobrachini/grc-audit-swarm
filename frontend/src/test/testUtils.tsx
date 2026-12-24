import type { ReactElement } from "react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render } from "@testing-library/react";
import { UnsavedWorkProvider } from "@/hooks/UnsavedWorkProvider";
import type {
  DecisionRef,
  DeficiencyView,
  EffectiveView,
  FindingView,
  GenerationRunSummary,
  SessionDetail,
} from "@/api/client";

/** A fresh QueryClient per test, with retries off so failures resolve fast. */
export function newTestQueryClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      queries: { retry: false, gcTime: 0 },
      mutations: { retry: false },
    },
  });
}

export function renderWithClient(ui: ReactElement, client = newTestQueryClient()) {
  // As a wrapper, so it also stays in place across rerender().
  return render(<QueryClientProvider client={client}>{ui}</QueryClientProvider>, {
    wrapper: UnsavedWorkProvider,
  });
}

/** A minimal, valid SessionDetail; override fields per test. */
export function makeSession(overrides: Partial<SessionDetail> = {}): SessionDetail {
  return {
    session_id: "s1",
    name: "Test audit",
    status: "WAITING_HUMAN_GATE_1",
    phase: 1,
    needs_input: true,
    created_at: "2026-01-01T00:00:00",
    prepared_by: "J. Rivera, IT Auditor",
    theme: "Test theme",
    business_context: "Test context",
    frameworks: ["COSO 2013"],
    current_human_dossier: "",
    racm_plan: null,
    working_papers: null,
    final_report: null,
    approval_trail: [],
    qa_rejection_reason: null,
    trail_verification: null,
    review_decisions: [],
    effective: null,
    review_decisions_required: false,
    ...overrides,
  };
}

/** One finished generation run of a phase. */
export function makeRun(run_id: string, phase: number): GenerationRunSummary {
  return {
    run_id,
    phase,
    started_at: "2026-01-01T00:00:00",
    ended_at: "2026-01-01T00:01:00",
    provider: "p",
    model: "m",
    qa_provider: "p",
    qa_model: "m",
    demo_mode: false,
    attempts: 1,
    outcome: "qa_approved",
  };
}

/** An effective view with no findings, deficiencies or decisions. */
export function makeEffective(overrides: Partial<EffectiveView> = {}): EffectiveView {
  return {
    decisions_required: true,
    deficiency_scale: "ICFR deficiency scale",
    findings: [],
    deficiencies: [],
    engagement_conclusion: null,
    missing_for_gate: {},
    reviewer_change_rate: { subjects_decided: 0, subjects_changed: 0, rate: null, published: false },
    stale_decision_ids: [],
    superseded_decision_ids: [],
    ...overrides,
  };
}

/** An unreviewed exception on CTRL-001. */
export function makeFindingView(overrides: Partial<FindingView> = {}): FindingView {
  const conclusions = {
    tod_conclusion: "Effective",
    toe_conclusion: "Exceptions noted",
    result: "Exception",
    preliminary_deficiency: true,
  };
  return {
    control_id: "CTRL-001",
    key_control: true,
    draft: conclusions,
    effective: conclusions,
    review_status: "not_reviewed",
    review: null,
    scope_limitation: null,
    differs_from_draft: false,
    review_required_for_gate_2: true,
    ...overrides,
  };
}

/** DEF-01, still carrying the AI draft's classification. */
export function makeDeficiencyView(overrides: Partial<DeficiencyView> = {}): DeficiencyView {
  const draft = {
    classification: "Significant Deficiency",
    likelihood: "Medium",
    magnitude: "High",
  };
  return {
    deficiency_id: "DEF-01",
    title: "MFA gap",
    related_findings: [],
    draft,
    effective: draft,
    classification_source: "ai_draft",
    classification_decision: null,
    differs_from_draft: false,
    writeup: null,
    management_response: null,
    ...overrides,
  };
}

/** A decision as the effective view carries it. */
export function makeDecision(overrides: Partial<DecisionRef> = {}): DecisionRef {
  return {
    decision_id: "d1",
    decision_type: "sign_off",
    decided_by: "M. Alvarez",
    identity_source: "declared",
    decided_at: "2026-01-01T00:00:00Z",
    rationale: "",
    values: {},
    supersedes: null,
    ...overrides,
  };
}
