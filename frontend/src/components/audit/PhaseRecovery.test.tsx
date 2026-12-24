import { beforeEach, describe, expect, it, vi } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { setReviewerToken } from "@/api/client";
import { makeSession, renderWithClient } from "@/test/testUtils";
import { MiddlePanel } from "@/components/layout/MiddlePanel";
import { ReviewerIdentityProvider } from "@/hooks/ReviewerIdentityProvider";

const fetchMock = vi.fn();

beforeEach(() => {
  setReviewerToken("");
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
});

describe("PhaseRecovery", () => {
  it("lets a reviewer get past a 401 by entering a token", async () => {
    const user = userEvent.setup();
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ detail: "Reviewer token required" }), { status: 401 })
    );
    fetchMock.mockResolvedValueOnce(new Response("{}", { status: 200 }));
    renderWithClient(
      <ReviewerIdentityProvider>
        <MiddlePanel
          session={makeSession({ status: "QA_REJECTED_PHASE_1" })}
          events={[]}
          onDeleted={vi.fn()}
        />
      </ReviewerIdentityProvider>
    );
    const retry = screen.getByRole("button", { name: /retry planning/i });
    expect(retry).toBeDisabled();
    // By role, not label, so that on a screen without the labels (or the token
    // field) this still gets to the 401 below.
    await user.type(screen.getByRole("textbox"), "M. Alvarez");
    await user.click(retry);
    expect(await screen.findByRole("alert")).toHaveTextContent("Reviewer token required");

    await user.type(screen.getByLabelText("Reviewer token (optional)"), "tok-123");
    await user.click(retry);

    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
    const [url, init] = fetchMock.mock.calls[1];
    expect(url).toBe("/api/sessions/s1/retry");
    expect(init.headers).toMatchObject({ "X-Reviewer-Token": "tok-123" });
    expect(JSON.parse(init.body)).toEqual({ phase: 1, human_id: "M. Alvarez" });
  });
});
