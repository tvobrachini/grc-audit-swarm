import { beforeEach, describe, expect, it, vi } from "vitest";
import { act, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { ApiError, api, type SessionDetail } from "@/api/client";
import {
  makeDecision,
  makeDeficiencyView,
  makeEffective,
  makeFindingView,
  makeRun,
  makeSession,
  newTestQueryClient,
  renderWithClient,
} from "@/test/testUtils";
import App from "./App";

vi.mock("@/api/client", async () => {
  const actual = await vi.importActual<typeof import("@/api/client")>("@/api/client");
  return {
    ...actual,
    api: {
      ...actual.api,
      config: vi.fn(),
      sessions: {
        ...actual.api.sessions,
        list: vi.fn(),
        get: vi.fn(),
        delete: vi.fn(),
        retry: vi.fn(),
        decisions: { record: vi.fn(), list: vi.fn() },
      },
    },
  };
});

const mockedApi = vi.mocked(api, { deep: true });
const down = new TypeError("Failed to fetch");

beforeEach(() => {
  vi.stubGlobal(
    "EventSource",
    class {
      close() {}
    }
  );
  mockedApi.config.mockResolvedValue({ demo_mode: false });
  mockedApi.sessions.list.mockReset();
  mockedApi.sessions.get.mockReset();
  mockedApi.sessions.delete.mockReset();
  mockedApi.sessions.decisions.record.mockReset();
});

describe("App with the API down", () => {
  it("does not claim there are no audits, and recovers on retry", async () => {
    const user = userEvent.setup();
    mockedApi.sessions.list.mockRejectedValue(down);
    renderWithClient(<App />);

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Could not load the audit list");
    expect(alert).toHaveTextContent("The server did not respond.");
    expect(screen.queryByText(/No audits yet/)).not.toBeInTheDocument();

    mockedApi.sessions.list.mockResolvedValue([]);
    await user.click(screen.getByRole("button", { name: "Retry" }));

    expect(await screen.findByText(/No audits yet/)).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("says an open audit is not updating and keeps it on screen", async () => {
    const user = userEvent.setup();
    const session = makeSession();
    mockedApi.sessions.list.mockResolvedValue([session]);
    mockedApi.sessions.get.mockResolvedValueOnce(session);
    const client = newTestQueryClient();
    renderWithClient(<App />, client);
    await user.click(await screen.findByRole("button", { name: /Test audit/ }));
    const name = await screen.findByPlaceholderText("Your name / ID");
    await user.type(name, "M. Alvarez");

    mockedApi.sessions.get.mockRejectedValue(new ApiError(502, "<html>Bad Gateway</html>"));
    await client.refetchQueries({ queryKey: ["session", "s1"] });

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("This audit is not updating");
    expect(alert).toHaveTextContent("The server answered with error 502.");
    // The same input, not a remounted one: typed text survives the outage.
    expect(screen.getByPlaceholderText("Your name / ID")).toBe(name);
    expect(name).toHaveValue("M. Alvarez");

    mockedApi.sessions.get.mockResolvedValue(session);
    await user.click(screen.getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(screen.queryByRole("alert")).not.toBeInTheDocument());
  });

  it("offers a retry when the selected audit cannot be loaded", async () => {
    const user = userEvent.setup();
    mockedApi.sessions.list.mockResolvedValue([makeSession()]);
    mockedApi.sessions.get.mockRejectedValue(down);
    renderWithClient(<App />);
    await user.click(await screen.findByRole("button", { name: /Test audit/ }));

    expect(await screen.findByRole("alert")).toHaveTextContent("Could not load this audit");
    expect(screen.queryByText(/Select an audit/)).not.toBeInTheDocument();
  });
});

describe("App: switching audits", () => {
  const gate2 = (session_id: string, name: string) =>
    makeSession({
      session_id,
      name,
      status: "WAITING_HUMAN_GATE_2",
      phase: 2,
      working_papers: {
        findings: [{ control_id: "CTRL-001", test_conclusion: "x", result: "Exception" }],
      },
      effective: makeEffective({ findings: [makeFindingView()] }),
    });

  /** Two audits; neither is in the query cache until it is opened. */
  function renderTwo(make: (id: string, name: string) => ReturnType<typeof makeSession>) {
    const sessions = [make("a", "Audit A"), make("b", "Audit B")];
    mockedApi.sessions.list.mockResolvedValue(sessions);
    mockedApi.sessions.get.mockImplementation((id) =>
      Promise.resolve(sessions.find((s) => s.session_id === id)!)
    );
    renderWithClient(<App />);
    const user = userEvent.setup();
    const open = async (name: string) => {
      await user.click(await screen.findByRole("button", { name: new RegExp(name) }));
      await screen.findByRole("heading", { name });
    };
    return { user, open };
  }

  async function typeChallenge(user: ReturnType<typeof userEvent.setup>) {
    await user.type(screen.getAllByPlaceholderText("Your name / ID")[0], "M. Alvarez");
    await user.click(screen.getByRole("button", { name: "Challenge" }));
    await user.type(screen.getByPlaceholderText("Rationale (required)"), "One quarter only.");
  }

  it("reports a decision that failed after the switch and keeps its text", async () => {
    let fail!: (error: Error) => void;
    mockedApi.sessions.decisions.record.mockReturnValue(
      new Promise((_, reject) => {
        fail = reject;
      })
    );
    const { user, open } = renderTwo(gate2);
    await open("Audit A");
    await typeChallenge(user);
    await user.click(screen.getByRole("button", { name: "Submit challenge" }));
    await open("Audit B");
    fail(new ApiError(409, "Superseded."));

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Audit A: Challenge on CTRL-001 failed");
    expect(alert).toHaveTextContent("Superseded.");

    await open("Audit A");
    expect(screen.getByDisplayValue("One quarter only.")).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Dismiss" }));
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("keeps a draft from A to B and back, out of sight on B and out of storage", async () => {
    const { user, open } = renderTwo(gate2);
    await open("Audit A");
    await typeChallenge(user);
    await open("Audit B");
    expect(screen.queryByDisplayValue("One quarter only.")).not.toBeInTheDocument();
    await open("Audit A");
    expect(screen.getByDisplayValue("One quarter only.")).toBeVisible();
    expect(JSON.stringify({ ...sessionStorage, ...localStorage })).not.toContain("quarter");
  });

  it("forgets a draft whose decision was saved while another audit was open", async () => {
    let save!: () => void;
    mockedApi.sessions.decisions.record.mockReturnValue(
      new Promise((resolve) => {
        save = () => resolve({} as never);
      })
    );
    const { user, open } = renderTwo(gate2);
    await open("Audit A");
    await typeChallenge(user);
    await user.click(screen.getByRole("button", { name: "Submit challenge" }));
    await open("Audit B");
    await open("Audit A");
    expect(screen.getByDisplayValue("One quarter only.")).toBeVisible();
    save();
    await waitFor(() =>
      expect(screen.queryByDisplayValue("One quarter only.")).not.toBeInTheDocument()
    );
  });

  it("keeps the reviewer's name when the next audit is not loaded yet", async () => {
    const { user, open } = renderTwo((session_id, name) => makeSession({ session_id, name }));
    await open("Audit A");
    await user.type(screen.getByPlaceholderText("Your name / ID"), "M. Alvarez");
    await open("Audit B");
    expect(screen.getByPlaceholderText("Your name / ID")).toHaveValue("M. Alvarez");
  });

  it("deleting A leaves B open, and forgets A's drafts", async () => {
    let done!: () => void;
    mockedApi.sessions.delete.mockReturnValue(
      new Promise((resolve) => {
        done = resolve;
      })
    );
    vi.stubGlobal("prompt", () => "J. Rivera");
    const { user, open } = renderTwo((session_id, name) => makeSession({ session_id, name }));
    await open("Audit A");
    await user.click(screen.getByRole("button", { name: /return for rework/i }));
    await user.type(screen.getByPlaceholderText(/what must change/i), "Notes on A.");
    await user.click(screen.getByTitle("Delete this audit"));
    await open("Audit B");
    const loads = mockedApi.sessions.list.mock.calls.length;
    done();
    await waitFor(() =>
      expect(mockedApi.sessions.list.mock.calls.length).toBeGreaterThan(loads)
    );
    expect(screen.getByRole("heading", { name: "Audit B" })).toBeInTheDocument();

    await open("Audit A");
    expect(screen.queryByDisplayValue("Notes on A.")).not.toBeInTheDocument();
  });
});

describe("App: drafts and the artifact they are about", () => {
  type User = ReturnType<typeof userEvent.setup>;
  const RATIONALE = /^Rationale/;

  /** act(), plus the timer tick in which react-query tells React. */
  const settle = (action: () => unknown) =>
    act(async () => {
      await action();
      await new Promise((resolve) => setTimeout(resolve, 5));
    });

  /** Opens audit A. server() is what a poll of A brings next. */
  async function openA(first: SessionDetail) {
    const store: Record<string, SessionDetail> = {
      a: first,
      b: makeSession({ session_id: "b", name: "Audit B" }),
    };
    mockedApi.sessions.list.mockImplementation(() => Promise.resolve(Object.values(store)));
    mockedApi.sessions.get.mockImplementation((id) => Promise.resolve(store[id]));
    const client = newTestQueryClient();
    renderWithClient(<App />, client);
    const user = userEvent.setup();
    const open = async (name: string) => {
      await user.click(await screen.findByRole("button", { name: new RegExp(name) }));
      await screen.findByRole("heading", { name });
    };
    const server = async (next: SessionDetail) => {
      store.a = next;
      await settle(() => client.refetchQueries({ queryKey: ["session", "a"] }));
    };
    await open("Audit A");
    await user.type(screen.getAllByPlaceholderText("Your name / ID")[0], "M");
    return { user, open, server };
  }

  function pendingSave() {
    let save!: () => void;
    let fail!: (error: Error) => void;
    mockedApi.sessions.decisions.record.mockReturnValue(
      new Promise((resolve, reject) => {
        save = () => resolve({} as never);
        fail = reject;
      })
    );
    return { save: () => settle(save), fail: (e: Error) => settle(() => fail(e)) };
  }

  const auditA = (overrides: Partial<SessionDetail>) =>
    makeSession({ session_id: "a", name: "Audit A", ...overrides });

  const gate2 = (run: string, overrides = {}) =>
    auditA({
      status: "WAITING_HUMAN_GATE_2",
      phase: 2,
      generation_runs: [makeRun("p1", 1), makeRun(run, 2)],
      working_papers: {
        findings: [{ control_id: "CTRL-001", test_conclusion: "x", result: "Exception" }],
      },
      effective: makeEffective({ findings: [makeFindingView(overrides)] }),
    });
  const gate3 = (run: string) =>
    auditA({
      status: "WAITING_HUMAN_GATE_3",
      phase: 3,
      generation_runs: [makeRun("p1", 1), makeRun("p2", 2), makeRun(run, 3)],
      final_report: {
        executive_summary: "x",
        deficiency_evaluations: [
          {
            deficiency_id: "DEF-01",
            title: "Gap",
            classification: "Significant Deficiency",
            likelihood: "High",
            magnitude: "High",
            related_findings: [],
          },
        ],
      },
      effective: makeEffective({ deficiencies: [makeDeficiencyView()] }),
    });
  const qaRejected = (run: string) =>
    auditA({
      status: "QA_REJECTED_PHASE_1",
      qa_rejection_reason: `Reason of ${run}`,
      racm_plan: { theme: "x", risks: [] },
      generation_runs: [makeRun(run, 1)],
    });

  const type = async (user: User, button: RegExp, field: RegExp, text = "Old reason.") => {
    await user.click(screen.getByRole("button", { name: button }));
    await user.type(screen.getByPlaceholderText(field), text);
  };
  const forms: [string, (run: string) => SessionDetail, RegExp, RegExp][] = [
    ["Gate 2 challenge", gate2, /^Challenge$/, RATIONALE],
    ["Gate 3 classification", gate3, /^Classify$/, RATIONALE],
    ["Gate 3 engagement conclusion", gate3, /record engagement/i, RATIONALE],
    ["QA override", qaRejected, /Approve despite/, /Why is proceeding/],
    ["return for rework", gate2, /return for rework/i, /what must change/i],
  ];

  it.each(forms)("%s: a poll keeps the draft, a re-run drops it for good", async (...form) => {
    const [, make, button, field] = form;
    const { user, open, server } = await openA(make("r1"));
    await type(user, button, field);
    await server(make("r1"));
    expect(screen.getByDisplayValue("Old reason.")).toBeVisible();

    // Another reviewer had it re-run while this one was looking at audit B.
    await open("Audit B");
    await server(make("r2"));
    await open("Audit A");
    await waitFor(() =>
      expect(screen.queryByDisplayValue("Old reason.")).not.toBeInTheDocument()
    );
    // Removed, not just hidden: it is not there for the old version either.
    await server(make("r1"));
    expect(screen.queryByDisplayValue("Old reason.")).not.toBeInTheDocument();
  });

  it("reports a save that fails after its artifact was replaced", async () => {
    const { fail } = pendingSave();
    const { user, server } = await openA(gate2("r1"));
    await type(user, /^Challenge$/, RATIONALE);
    await user.click(screen.getByRole("button", { name: "Submit challenge" }));
    await server(gate2("r2"));
    await fail(new Error("Not saved"));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Audit A: Challenge on CTRL-001 failed"
    );
  });

  it("blocks a second submit after A, B, A, and keeps text typed since the first", async () => {
    const { save } = pendingSave();
    const { user, open } = await openA(gate2("r1"));
    await type(user, /^Challenge$/, RATIONALE, "v1");
    await user.click(screen.getByRole("button", { name: "Submit challenge" }));
    await open("Audit B");
    await open("Audit A");
    await user.type(screen.getByPlaceholderText(RATIONALE), " and more");
    expect(screen.getByRole("button", { name: "Submit challenge" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Sign off" })).toBeDisabled();

    await save();
    expect(screen.getByDisplayValue("v1 and more")).toBeVisible();
    await waitFor(() =>
      expect(screen.getByRole("button", { name: "Submit challenge" })).toBeEnabled()
    );
    expect(mockedApi.sessions.decisions.record).toHaveBeenCalledOnce();
  });

  it.each([forms[3], forms[4]])("%s: Cancel discards the text", async (...form) => {
    const [, make, button, field] = form;
    const { user } = await openA(make("r1"));
    await type(user, button, field);
    await user.click(screen.getByRole("button", { name: "Cancel" }));
    await user.click(screen.getByRole("button", { name: button }));
    expect(screen.getByPlaceholderText(field)).toHaveValue("");
  });

  it("does not show a challenge left open at Gate 2 at Gate 3", async () => {
    const NOT_TESTED = {
      tod_conclusion: "Not tested",
      toe_conclusion: "Not tested",
      result: "Not tested",
      preliminary_deficiency: false,
    };
    const atGate2 = gate2("r1", { effective: NOT_TESTED });
    const { user, server } = await openA(atGate2);
    await type(user, /^Challenge$/, RATIONALE);
    await server({
      ...atGate2,
      status: "WAITING_HUMAN_GATE_3",
      phase: 3,
      final_report: { executive_summary: "x", deficiency_evaluations: [] },
    });
    // The finding itself is there, with the form that belongs to this gate.
    expect(screen.getByRole("button", { name: /scope limitation/i })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Submit challenge" })).not.toBeInTheDocument();
  });

  it("shows the body of a card that a failed save opened after A, B, A", async () => {
    const { fail } = pendingSave();
    const { user, open } = await openA(gate2("r1"));
    await user.click(screen.getByRole("button", { name: "Sign off" }));
    await user.click(screen.getByRole("button", { name: /CTRL-001/ }));
    await open("Audit B");
    await open("Audit A");
    await fail(new Error("Not saved"));
    expect(screen.getByRole("button", { name: /CTRL-001/ })).toHaveAttribute(
      "aria-expanded",
      "true"
    );
    expect(screen.getByText(/Conclusion of record/)).toBeVisible();
  });

  it("blocks Re-sign off until a newer decision is dealt with", async () => {
    const { user, server } = await openA(gate2("r1"));
    await type(user, /^Challenge$/, RATIONALE);
    await server(gate2("r1", { review: makeDecision({ decision_id: "theirs" }) }));
    expect(screen.getByRole("button", { name: "Re-sign off" })).toBeDisabled();
    await user.click(screen.getByRole("button", { name: "Replace it with mine" }));
    expect(screen.getByRole("button", { name: "Re-sign off" })).toBeEnabled();
  });
});
