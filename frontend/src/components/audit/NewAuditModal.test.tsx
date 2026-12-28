import { useState } from "react";
import { describe, expect, it, vi, beforeEach } from "vitest";
import { act, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { api } from "@/api/client";
import { renderWithClient } from "@/test/testUtils";
import { ActionFailures } from "@/components/ui/ActionFailures";
import { NewAuditModal } from "./NewAuditModal";

vi.mock("@/api/client", async () => {
  const actual = await vi.importActual<typeof import("@/api/client")>("@/api/client");
  return {
    ...actual,
    api: {
      ...actual.api,
      config: vi.fn(),
      sessions: { ...actual.api.sessions, create: vi.fn(), createWithDocument: vi.fn() },
    },
  };
});

const mockedApi = vi.mocked(api, { deep: true });

beforeEach(() => {
  mockedApi.config.mockReset();
  mockedApi.config.mockResolvedValue({ demo_mode: false });
  mockedApi.sessions.create.mockReset();
  mockedApi.sessions.createWithDocument.mockReset();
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

  it("keeps self-review off by default and omits it from the create body", async () => {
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
    const toggle = screen.getByRole("checkbox", { name: "Self-review mode" });
    expect(toggle).not.toBeChecked();
    expect(screen.queryByLabelText(/Reason for self-review/i)).not.toBeInTheDocument();

    await user.type(screen.getByPlaceholderText(/S3 Exposure Assessment/i), "IAM review");
    await user.type(
      screen.getByPlaceholderText(/Describe the environment/i),
      "Production AWS account."
    );
    await user.type(screen.getByPlaceholderText(/J\. Rivera/i), "J. Rivera, IT Auditor");
    await user.click(screen.getByRole("button", { name: /launch audit/i }));

    expect(mockedApi.sessions.create).toHaveBeenCalledTimes(1);
    const body = mockedApi.sessions.create.mock.calls[0][0];
    expect(body.self_review).toBeUndefined();
    expect(body.self_review_reason).toBeUndefined();
  });

  it("requires a written reason for self-review and sends it on create", async () => {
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

    const launch = screen.getByRole("button", { name: /launch audit/i });
    expect(launch).toBeEnabled();

    await user.click(screen.getByRole("checkbox", { name: "Self-review mode" }));
    const reason = screen.getByLabelText(/Reason for self-review/i);
    expect(launch).toBeDisabled();
    expect(screen.getByRole("alert")).toHaveTextContent(/written reason is required/i);
    expect(screen.getByText(/preparer may also approve/i)).toBeInTheDocument();

    await user.type(reason, "...");
    expect(launch).toBeDisabled();
    expect(screen.getByRole("alert")).toHaveTextContent(/punctuation alone/i);

    await user.clear(reason);
    await user.type(reason, "  Sole practitioner; no other qualified reviewer.  ");
    expect(launch).toBeEnabled();
    await user.click(launch);

    expect(mockedApi.sessions.create).toHaveBeenCalledWith(
      expect.objectContaining({
        prepared_by: "J. Rivera, IT Auditor",
        self_review: true,
        self_review_reason: "Sole practitioner; no other qualified reviewer.",
      })
    );
  });

  it("rejects invisible characters in the self-review reason", async () => {
    const user = userEvent.setup();
    renderWithClient(<NewAuditModal onClose={vi.fn()} onCreated={vi.fn()} />);
    await user.type(screen.getByPlaceholderText(/S3 Exposure Assessment/i), "IAM review");
    await user.type(
      screen.getByPlaceholderText(/Describe the environment/i),
      "Production AWS account."
    );
    await user.type(screen.getByPlaceholderText(/J\. Rivera/i), "J. Rivera");
    await user.click(screen.getByRole("checkbox", { name: "Self-review mode" }));
    await user.type(
      screen.getByLabelText(/Reason for self-review/i),
      "Solo auditor\u200b"
    );
    expect(screen.getByRole("alert")).toHaveTextContent(/invisible or control/i);
    expect(screen.getByRole("button", { name: /launch audit/i })).toBeDisabled();
  });

  it("links the validation alert via aria attributes and clears when toggled off", async () => {
    const user = userEvent.setup();
    mockedApi.sessions.create.mockResolvedValue({
      session_id: "s1",
      name: "IAM review audit",
      status: "RUNNING_PHASE_1",
      phase: 1,
      needs_input: false,
      created_at: "",
      prepared_by: "J. Rivera",
    });

    renderWithClient(<NewAuditModal onClose={vi.fn()} onCreated={vi.fn()} />);
    await user.type(screen.getByPlaceholderText(/S3 Exposure Assessment/i), "IAM review");
    await user.type(
      screen.getByPlaceholderText(/Describe the environment/i),
      "Production AWS account."
    );
    await user.type(screen.getByPlaceholderText(/J\. Rivera/i), "J. Rivera");

    const toggle = screen.getByRole("checkbox", { name: "Self-review mode" });
    const launch = screen.getByRole("button", { name: /launch audit/i });
    await user.click(toggle);

    const reason = screen.getByLabelText(/Reason for self-review/i);
    const alert = screen.getByRole("alert");
    expect(reason).toHaveAttribute("aria-invalid", "true");
    expect(reason).toHaveAttribute("aria-describedby", alert.id);
    expect(launch).toBeDisabled();

    await user.type(reason, "...");
    expect(reason).toHaveAttribute("aria-invalid", "true");
    expect(launch).toBeDisabled();

    // Unchecking clears the alert, re-enables Launch, and omits both fields.
    await user.click(toggle);
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(launch).toBeEnabled();
    await user.click(launch);

    expect(mockedApi.sessions.create).toHaveBeenCalledTimes(1);
    const body = mockedApi.sessions.create.mock.calls[0][0];
    expect(body.self_review).toBeUndefined();
    expect(body.self_review_reason).toBeUndefined();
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

  /** As in the app: the dialog can be reopened, failures show behind it. */
  function Launcher({ onCreated }: { onCreated: (id: string) => void }) {
    const [open, setOpen] = useState(false);
    return (
      <>
        <ActionFailures />
        <button onClick={() => setOpen(true)}>New</button>
        {open && <NewAuditModal onClose={() => setOpen(false)} onCreated={onCreated} />}
      </>
    );
  }

  /** Fills in the form, with a document, and launches; the server hangs. */
  async function launch(onCreated = vi.fn()) {
    const user = userEvent.setup();
    let succeed!: () => void;
    let fail!: (error: Error) => void;
    mockedApi.sessions.createWithDocument.mockReturnValue(
      new Promise((resolve, reject) => {
        succeed = () => resolve({ session_id: "s9" } as never);
        fail = reject;
      })
    );
    renderWithClient(<Launcher onCreated={onCreated} />);
    await user.click(screen.getByRole("button", { name: "New" }));
    await user.type(screen.getByPlaceholderText(/S3 Exposure Assessment/i), "IAM");
    await user.type(screen.getByPlaceholderText(/J\. Rivera/i), "J. Rivera");
    await user.upload(document.querySelector<HTMLInputElement>("input[type=file]")!, [
      new File(["x"], "scope.txt", { type: "text/plain" }),
    ]);
    await user.click(screen.getByRole("button", { name: /launch audit/i }));
    return {
      user,
      onCreated,
      succeed: () => act(async () => succeed()),
      fail: () => act(async () => fail(new Error("The server did not respond"))),
    };
  }

  it("shows a launch failure in the dialog while it is open", async () => {
    const { fail } = await launch();
    await fail();
    const alert = await screen.findByRole("alert");
    expect(screen.getByRole("dialog")).toContainElement(alert);
    expect(alert).toHaveTextContent("The server did not respond");
  });

  it.each(["Escape", "Cancel", "Close"])(
    "%s leaves a hung launch; its failure is reported and the form kept",
    async (way) => {
      const { user, fail } = await launch();
      if (way === "Escape") await user.keyboard("{Escape}");
      else await user.click(screen.getByRole("button", { name: way }));
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument();

      await fail();
      expect(await screen.findByRole("alert")).toHaveTextContent(
        "IAM: Launching the audit failed"
      );
      await user.click(screen.getByRole("button", { name: "New" }));
      expect(screen.getByDisplayValue("IAM")).toBeInTheDocument();
      expect(screen.getByText(/Still attached: scope.txt/)).toBeInTheDocument();
      expect(screen.getByRole("button", { name: /launch audit/i })).toBeEnabled();
      await user.click(screen.getByRole("button", { name: "Remove" }));
      expect(screen.queryByText(/Still attached/)).not.toBeInTheDocument();
    }
  );

  it("does not launch twice, or switch audits, after the dialog was left", async () => {
    const { user, succeed, onCreated } = await launch();
    await user.keyboard("{Escape}");
    await user.click(screen.getByRole("button", { name: "New" }));
    expect(screen.getByRole("button", { name: "Launching..." })).toBeDisabled();
    await succeed();
    expect(onCreated).not.toHaveBeenCalled();
    expect(screen.getByPlaceholderText(/S3 Exposure Assessment/i)).toHaveValue("");
  });

  it("starts the next audit empty, even if the form was edited during the launch", async () => {
    const { user, succeed } = await launch();
    await user.type(screen.getByPlaceholderText(/S3 Exposure/), " edited");
    await succeed();
    await user.click(await screen.findByRole("button", { name: "New" }));
    expect(screen.getByPlaceholderText(/S3 Exposure/)).toHaveValue("");
    expect(screen.queryByText(/Still attached/)).not.toBeInTheDocument();
  });

  it("opens empty after a launch that succeeded while the form was open again and edited", async () => {
    const { user, succeed } = await launch();
    await user.keyboard("{Escape}");
    await user.click(screen.getByRole("button", { name: "New" }));
    await user.type(screen.getByPlaceholderText(/S3 Exposure/), " edited");
    await user.keyboard("{Escape}");
    await succeed();
    await user.click(screen.getByRole("button", { name: "New" }));
    expect(screen.getByPlaceholderText(/S3 Exposure/)).toHaveValue("");
    expect(screen.getByPlaceholderText(/J\. Rivera/)).toHaveValue("");
    expect(screen.queryByText(/Still attached/)).not.toBeInTheDocument();
  });

  it("opens the new audit when the launch succeeds with the dialog open", async () => {
    const { succeed, onCreated } = await launch();
    await succeed();
    expect(onCreated).toHaveBeenCalledWith("s9");
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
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

  it("hides the scope confirmation checkbox when scope_confirmation_required is false or undefined", async () => {
    const user = userEvent.setup();
    let resolveUndefined!: (value: { demo_mode: boolean }) => void;
    mockedApi.config.mockReturnValueOnce(
      new Promise((resolve) => {
        resolveUndefined = resolve;
      })
    );
    mockedApi.sessions.create.mockResolvedValue({
      session_id: "s1",
      name: "IAM review audit",
      status: "RUNNING_PHASE_1",
      phase: 1,
      needs_input: false,
      created_at: "",
      prepared_by: "J. Rivera",
    });

    const { unmount } = renderWithClient(
      <NewAuditModal onClose={vi.fn()} onCreated={vi.fn()} />
    );
    await user.type(screen.getByPlaceholderText(/S3 Exposure Assessment/i), "IAM review");
    await user.type(
      screen.getByPlaceholderText(/Describe the environment/i),
      "Production AWS account."
    );
    await user.type(screen.getByPlaceholderText(/J\. Rivera/i), "J. Rivera");
    await act(async () => resolveUndefined({ demo_mode: false }));

    const launch = screen.getByRole("button", { name: /launch audit/i });
    await vi.waitFor(() => expect(launch).toBeEnabled());
    expect(
      screen.queryByRole("checkbox", {
        name: /I confirm the scope text and uploaded document contain no unmasked client data/i,
      })
    ).not.toBeInTheDocument();
    await user.click(launch);
    expect(mockedApi.sessions.create).toHaveBeenCalledTimes(1);
    expect(
      mockedApi.sessions.create.mock.calls[0][0].scope_no_client_data_confirmed
    ).toBeUndefined();
    unmount();

    let resolveFalse!: (value: {
      demo_mode: boolean;
      scope_confirmation_required: boolean;
    }) => void;
    mockedApi.config.mockReturnValueOnce(
      new Promise((resolve) => {
        resolveFalse = resolve;
      })
    );
    renderWithClient(<NewAuditModal onClose={vi.fn()} onCreated={vi.fn()} />);
    await user.type(screen.getByPlaceholderText(/S3 Exposure Assessment/i), "IAM review");
    await user.type(
      screen.getByPlaceholderText(/Describe the environment/i),
      "Production AWS account."
    );
    await user.type(screen.getByPlaceholderText(/J\. Rivera/i), "J. Rivera");
    await act(async () =>
      resolveFalse({ demo_mode: false, scope_confirmation_required: false })
    );
    await vi.waitFor(() =>
      expect(screen.getByRole("button", { name: /launch audit/i })).toBeEnabled()
    );
    expect(
      screen.queryByRole("checkbox", {
        name: /I confirm the scope text and uploaded document contain no unmasked client data/i,
      })
    ).not.toBeInTheDocument();
  });

  it("disables Launch Audit while app config is pending", async () => {
    const user = userEvent.setup();
    let resolveConfig!: (value: {
      demo_mode: boolean;
      scope_confirmation_required: boolean;
    }) => void;
    mockedApi.config.mockReturnValueOnce(
      new Promise((resolve) => {
        resolveConfig = resolve;
      })
    );

    renderWithClient(<NewAuditModal onClose={vi.fn()} onCreated={vi.fn()} />);
    await user.type(screen.getByPlaceholderText(/S3 Exposure Assessment/i), "IAM review");
    await user.type(
      screen.getByPlaceholderText(/Describe the environment/i),
      "Production AWS account."
    );
    await user.type(screen.getByPlaceholderText(/J\. Rivera/i), "J. Rivera");

    const launch = screen.getByRole("button", { name: /launch audit/i });
    expect(launch).toBeDisabled();

    await act(async () =>
      resolveConfig({ demo_mode: false, scope_confirmation_required: false })
    );
    await vi.waitFor(() => expect(launch).toBeEnabled());
    expect(
      screen.queryByRole("checkbox", {
        name: /I confirm the scope text and uploaded document contain no unmasked client data/i,
      })
    ).not.toBeInTheDocument();
  });

  it("fails closed when app config fails to load", async () => {
    const user = userEvent.setup();
    mockedApi.config.mockRejectedValueOnce(new Error("Config unavailable"));
    mockedApi.sessions.create.mockResolvedValue({
      session_id: "s3",
      name: "IAM review audit",
      status: "RUNNING_PHASE_1",
      phase: 1,
      needs_input: false,
      created_at: "",
      prepared_by: "J. Rivera",
    });

    renderWithClient(<NewAuditModal onClose={vi.fn()} onCreated={vi.fn()} />);
    const checkbox = await screen.findByRole("checkbox", {
      name: "I confirm the scope text and uploaded document contain no unmasked client data",
    });
    expect(checkbox).not.toBeChecked();
    expect(checkbox).toBeRequired();
    expect(
      screen.getByText(/configuration could not be loaded/i)
    ).toBeInTheDocument();

    await user.type(screen.getByPlaceholderText(/S3 Exposure Assessment/i), "IAM review");
    await user.type(
      screen.getByPlaceholderText(/Describe the environment/i),
      "Production AWS account."
    );
    await user.type(screen.getByPlaceholderText(/J\. Rivera/i), "J. Rivera");

    const launch = screen.getByRole("button", { name: /launch audit/i });
    expect(launch).toBeDisabled();

    await user.click(checkbox);
    expect(launch).toBeEnabled();
    await user.click(launch);

    expect(mockedApi.sessions.create).toHaveBeenCalledWith(
      expect.objectContaining({
        scope_no_client_data_confirmed: true,
      })
    );
  });

  it("shows the scope confirmation checkbox, blocks Launch until checked, and sends true on JSON create", async () => {
    const user = userEvent.setup();
    mockedApi.config.mockResolvedValue({
      demo_mode: false,
      scope_confirmation_required: true,
    });
    mockedApi.sessions.create.mockResolvedValue({
      session_id: "s1",
      name: "IAM review audit",
      status: "RUNNING_PHASE_1",
      phase: 1,
      needs_input: false,
      created_at: "",
      prepared_by: "J. Rivera",
    });

    renderWithClient(<NewAuditModal onClose={vi.fn()} onCreated={vi.fn()} />);
    const checkbox = await screen.findByRole("checkbox", {
      name: "I confirm the scope text and uploaded document contain no unmasked client data",
    });
    expect(checkbox).not.toBeChecked();
    expect(checkbox).toBeRequired();

    await user.type(screen.getByPlaceholderText(/S3 Exposure Assessment/i), "IAM review");
    await user.type(
      screen.getByPlaceholderText(/Describe the environment/i),
      "Production AWS account."
    );
    await user.type(screen.getByPlaceholderText(/J\. Rivera/i), "J. Rivera");

    const launch = screen.getByRole("button", { name: /launch audit/i });
    expect(launch).toBeDisabled();

    await user.click(checkbox);
    expect(launch).toBeEnabled();
    await user.click(launch);

    expect(mockedApi.sessions.create).toHaveBeenCalledWith(
      expect.objectContaining({
        scope_no_client_data_confirmed: true,
      })
    );
  });

  it("requires scope confirmation and sends true on multipart createWithDocument", async () => {
    const user = userEvent.setup();
    const file = new File(["scope text"], "scope.txt", { type: "text/plain" });
    mockedApi.config.mockResolvedValue({
      demo_mode: false,
      scope_confirmation_required: true,
    });
    mockedApi.sessions.createWithDocument.mockResolvedValue({
      session_id: "s2",
      name: "IAM review audit",
      status: "RUNNING_PHASE_1",
      phase: 1,
      needs_input: false,
      created_at: "",
      prepared_by: "J. Rivera",
    });

    renderWithClient(<NewAuditModal onClose={vi.fn()} onCreated={vi.fn()} />);
    const checkbox = await screen.findByRole("checkbox", {
      name: "I confirm the scope text and uploaded document contain no unmasked client data",
    });
    await user.type(screen.getByPlaceholderText(/S3 Exposure Assessment/i), "IAM review");
    await user.type(screen.getByPlaceholderText(/J\. Rivera/i), "J. Rivera");
    await user.upload(document.querySelector<HTMLInputElement>("input[type=file]")!, [file]);

    const launch = screen.getByRole("button", { name: /launch audit/i });
    expect(launch).toBeDisabled();

    await user.click(checkbox);
    expect(launch).toBeEnabled();
    await user.click(launch);

    expect(mockedApi.sessions.createWithDocument).toHaveBeenCalledWith(
      expect.objectContaining({
        scope_no_client_data_confirmed: true,
      }),
      file
    );
  });

  it("resets the scope confirmation checkbox when the modal is reopened", async () => {
    const user = userEvent.setup();
    mockedApi.config.mockResolvedValue({
      demo_mode: false,
      scope_confirmation_required: true,
    });

    renderWithClient(<Launcher onCreated={vi.fn()} />);
    await user.click(screen.getByRole("button", { name: "New" }));
    const checkbox = await screen.findByRole("checkbox", {
      name: "I confirm the scope text and uploaded document contain no unmasked client data",
    });
    await user.click(checkbox);
    expect(checkbox).toBeChecked();

    await user.keyboard("{Escape}");
    await user.click(screen.getByRole("button", { name: "New" }));
    const reopened = await screen.findByRole("checkbox", {
      name: "I confirm the scope text and uploaded document contain no unmasked client data",
    });
    expect(reopened).not.toBeChecked();
  });

  it("clears the scope confirmation of a form open again when the launch succeeds", async () => {
    const user = userEvent.setup();
    mockedApi.config.mockResolvedValue({
      demo_mode: false,
      scope_confirmation_required: true,
    });
    let succeed!: () => void;
    mockedApi.sessions.create.mockReturnValue(
      new Promise((resolve) => {
        succeed = () => resolve({ session_id: "s9" } as never);
      })
    );
    const confirmation = () => screen.findByRole("checkbox", { name: /no unmasked client data/ });

    renderWithClient(<Launcher onCreated={vi.fn()} />);
    await user.click(screen.getByRole("button", { name: "New" }));
    await user.type(screen.getByPlaceholderText(/S3 Exposure/), "IAM");
    await user.type(screen.getByPlaceholderText(/Describe the environment/), "Production.");
    await user.type(screen.getByPlaceholderText(/J\. Rivera/), "J. Rivera");
    await user.click(await confirmation());
    await user.click(screen.getByRole("button", { name: /launch audit/i }));
    expect(mockedApi.sessions.create).toHaveBeenCalledOnce();
    await user.keyboard("{Escape}");
    await user.click(screen.getByRole("button", { name: "New" }));
    expect(await confirmation()).not.toBeChecked();
    await user.click(await confirmation());
    expect(await confirmation()).toBeChecked();

    await act(async () => succeed());
    expect(screen.getByPlaceholderText(/S3 Exposure/)).toHaveValue("");
    expect(await confirmation()).not.toBeChecked();
    await user.type(screen.getByPlaceholderText(/S3 Exposure/), "KMS");
    await user.type(screen.getByPlaceholderText(/Describe the environment/), "Keys.");
    await user.type(screen.getByPlaceholderText(/J\. Rivera/), "J. Rivera");
    expect(screen.getByRole("button", { name: /launch audit/i })).toBeDisabled();
    await user.click(await confirmation());
    expect(await confirmation()).toBeChecked();
    expect(screen.getByRole("button", { name: /launch audit/i })).toBeEnabled();
  });
});
