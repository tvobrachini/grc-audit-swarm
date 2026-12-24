import { beforeEach, describe, expect, it, vi } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { ApiError, api } from "@/api/client";
import {
  makeEffective,
  makeFindingView,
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
