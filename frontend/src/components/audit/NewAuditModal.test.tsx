import { useState } from "react";
import { describe, expect, it, vi, beforeEach } from "vitest";
import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { api } from "@/api/client";
import { renderWithClient } from "@/test/testUtils";
import { NewAuditModal } from "./NewAuditModal";

vi.mock("@/api/client", async () => {
  const actual = await vi.importActual<typeof import("@/api/client")>("@/api/client");
  return {
    ...actual,
    api: {
      ...actual.api,
      sessions: { ...actual.api.sessions, create: vi.fn(), createWithDocument: vi.fn() },
    },
  };
});

const mockedApi = vi.mocked(api, { deep: true });

beforeEach(() => {
  mockedApi.sessions.create.mockReset();
});

describe("NewAuditModal", () => {
  it("keeps Launch Audit disabled until prepared_by is filled in", async () => {
    const user = userEvent.setup();
    renderWithClient(<NewAuditModal onClose={vi.fn()} onCreated={vi.fn()} />);

    await user.type(screen.getByPlaceholderText(/S3 Exposure Assessment/i), "IAM review");
    await user.type(
      screen.getByPlaceholderText(/Describe the environment/i),
      "Production AWS account."
    );

    const launch = screen.getByRole("button", { name: /launch audit/i });
    expect(launch).toBeDisabled();

    await user.type(screen.getByPlaceholderText(/J\. Rivera/i), "J. Rivera, IT Auditor");
    expect(launch).toBeEnabled();
  });

  it("explains that the preparer cannot approve gates", () => {
    renderWithClient(<NewAuditModal onClose={vi.fn()} onCreated={vi.fn()} />);
    expect(
      screen.getByText(/preparer cannot approve gates|preparer cannot approve/i)
    ).toBeInTheDocument();
  });

  it("sends prepared_by and control-framework defaults on create", async () => {
    const user = userEvent.setup();
    mockedApi.sessions.create.mockResolvedValue({
      session_id: "s1",
      name: "IAM review audit",
      status: "RUNNING_PHASE_1",
      phase: 1,
      needs_input: false,
      created_at: "",
      prepared_by: "J. Rivera, IT Auditor",
    });

    renderWithClient(<NewAuditModal onClose={vi.fn()} onCreated={vi.fn()} />);
    await user.type(screen.getByPlaceholderText(/S3 Exposure Assessment/i), "IAM review");
    await user.type(
      screen.getByPlaceholderText(/Describe the environment/i),
      "Production AWS account."
    );
    await user.type(screen.getByPlaceholderText(/J\. Rivera/i), "J. Rivera, IT Auditor");
    await user.click(screen.getByRole("button", { name: /launch audit/i }));

    expect(mockedApi.sessions.create).toHaveBeenCalledWith(
      expect.objectContaining({
        prepared_by: "J. Rivera, IT Auditor",
        frameworks: ["COSO 2013", "NIST SP 800-53", "CIS Controls"],
      })
    );
  });

  it("takes focus, closes on Escape and gives focus back", async () => {
    const user = userEvent.setup();
    function Opener() {
      const [open, setOpen] = useState(false);
      return (
        <>
          <button onClick={() => setOpen(true)}>New</button>
          {open && <NewAuditModal onClose={() => setOpen(false)} onCreated={vi.fn()} />}
        </>
      );
    }
    renderWithClient(<Opener />);
    await user.click(screen.getByRole("button", { name: "New" }));
    expect(screen.getByPlaceholderText(/S3 Exposure Assessment/i)).toHaveFocus();

    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "New" })).toHaveFocus();
  });

  it("names the close button", async () => {
    const user = userEvent.setup();
    const onClose = vi.fn();
    renderWithClient(<NewAuditModal onClose={onClose} onCreated={vi.fn()} />);
    await user.click(screen.getByRole("button", { name: "Close" }));
    expect(onClose).toHaveBeenCalled();
  });

  it("stays open while launching, so a failure is seen", async () => {
    const user = userEvent.setup();
    const onClose = vi.fn();
    let fail!: (error: Error) => void;
    mockedApi.sessions.create.mockReturnValue(
      new Promise((_, reject) => {
        fail = reject;
      })
    );
    renderWithClient(<NewAuditModal onClose={onClose} onCreated={vi.fn()} />);
    await user.type(screen.getByPlaceholderText(/S3 Exposure Assessment/i), "IAM");
    await user.type(screen.getByPlaceholderText(/Describe the environment/i), "AWS");
    await user.type(screen.getByPlaceholderText(/J\. Rivera/i), "J. Rivera");
    await user.click(screen.getByRole("button", { name: /launch audit/i }));

    await user.keyboard("{Escape}");
    await user.click(screen.getByRole("button", { name: "Cancel" }));
    await user.click(screen.getByRole("button", { name: "Close" }));
    expect(onClose).not.toHaveBeenCalled();

    fail(new Error("The server did not respond"));
    expect(await screen.findByRole("alert")).toHaveTextContent("The server did not respond");
    await user.keyboard("{Escape}");
    expect(onClose).toHaveBeenCalledOnce();
  });

  it("keeps Tab inside the dialog", async () => {
    const user = userEvent.setup();
    renderWithClient(
      <>
        <button>Behind</button>
        <NewAuditModal onClose={vi.fn()} onCreated={vi.fn()} />
        <button>After</button>
      </>
    );
    const close = screen.getByRole("button", { name: "Close" });
    const cancel = screen.getByRole("button", { name: "Cancel" }); // Launch is disabled
    close.focus();
    await user.tab({ shift: true });
    expect(cancel).toHaveFocus();
    await user.tab();
    expect(close).toHaveFocus();
  });
});
