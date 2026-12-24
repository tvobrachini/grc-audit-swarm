import { beforeEach, describe, expect, it, vi } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { ApiError, api } from "@/api/client";
import { makeSession, newTestQueryClient, renderWithClient } from "@/test/testUtils";
import App from "./App";

vi.mock("@/api/client", async () => {
  const actual = await vi.importActual<typeof import("@/api/client")>("@/api/client");
  return {
    ...actual,
    api: {
      ...actual.api,
      config: vi.fn(),
      sessions: { ...actual.api.sessions, list: vi.fn(), get: vi.fn() },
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
