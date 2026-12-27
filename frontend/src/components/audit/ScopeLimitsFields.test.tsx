import { useState } from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { act, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { QueryClient } from "@tanstack/react-query";
import { api, ApiError, type AppConfig } from "@/api/client";
import { newTestQueryClient, renderWithClient } from "@/test/testUtils";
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
const ACCOUNT = "123456789012";
const CONFIG: AppConfig = {
  demo_mode: false,
  mask_llm_prompts: "auto",
  available_tools: [
    { id: "list_public_s3_buckets", label: "List Public S3 Buckets", source_type: "aws", regional: false },
    { id: "get_kms_key_rotation", label: "Get KMS Key Rotation", source_type: "aws", regional: true },
  ],
};
const LIMIT_FIELDS = [
  "audit_period",
  "mask_terms",
  "expected_account_id",
  "aws_regions",
  "selected_tools",
];

beforeEach(() => {
  mockedApi.config.mockReset().mockResolvedValue(CONFIG);
  mockedApi.sessions.create.mockReset().mockResolvedValue({
    session_id: "s1",
    audit_period: "FY2026",
    expected_account_fingerprint: "sha256:aaaaaaaaaaaaaaaa",
  } as never);
  mockedApi.sessions.createWithDocument.mockReset();
});

function App() {
  const [open, setOpen] = useState(true);
  return (
    <>
      <ActionFailures />
      <button onClick={() => setOpen(true)}>New</button>
      {open && <NewAuditModal onClose={() => setOpen(false)} onCreated={vi.fn()} />}
    </>
  );
}

const section = () => screen.getByRole("button", { name: /Scope and data limits/ });
const launchButton = () => screen.getByRole("button", { name: /launch audit/i });
const account = () => screen.getByRole("textbox", { name: "AWS account ID" });
const sent = (call = 0) => mockedApi.sessions.create.mock.calls[call][0];

/** Opens the form with its required fields filled in, and the section. */
async function openForm() {
  const user = userEvent.setup();
  const client = newTestQueryClient();
  renderWithClient(<App />, client);
  await user.type(screen.getByPlaceholderText(/S3 Exposure Assessment/i), "IAM");
  await user.type(screen.getByPlaceholderText(/Describe the environment/i), "Production.");
  await user.type(screen.getByPlaceholderText(/J\. Rivera/i), "J. Rivera");
  await vi.waitFor(() => expect(launchButton()).toBeEnabled());
  await user.click(section());
  return { user, client };
}

describe("New Audit: period and limits", () => {
  it("shows the period, and keeps the limits collapsed until asked for", async () => {
    const user = userEvent.setup();
    renderWithClient(<App />);
    expect(screen.getByRole("textbox", { name: /Audit period/ })).toBeVisible();
    expect(section()).toHaveAttribute("aria-expanded", "false");
    expect(screen.queryByLabelText("AWS regions")).not.toBeInTheDocument();
    section().focus();
    await user.keyboard("{Enter}");
    expect(section()).toHaveAttribute("aria-expanded", "true");
    expect(await screen.findByLabelText("AWS regions")).toBeVisible();
  });

  it("sends none of the fields when they are empty", async () => {
    const { user } = await openForm();
    await user.type(screen.getByRole("textbox", { name: /Audit period/ }), "  ");
    await user.type(screen.getByLabelText("Terms to mask"), " \n ");
    await user.click(launchButton());
    for (const field of LIMIT_FIELDS) expect(sent()).not.toHaveProperty(field);
  });

  it("sends what was filled in", async () => {
    const { user } = await openForm();
    await user.type(screen.getByRole("textbox", { name: /Audit period/ }), " FY2026 ");
    await user.type(screen.getByLabelText("Terms to mask"), "Acme, Inc.\nZeus");
    await user.type(account(), ACCOUNT);
    await user.type(screen.getByLabelText("AWS regions"), "us-east-1, EU-west-1");
    const tools = within(screen.getByRole("group", { name: "Evidence tools" }));
    await user.click(tools.getByRole("checkbox", { name: "Get KMS Key Rotation (by region)" }));
    await user.click(section());
    expect(section()).toHaveTextContent("4 set");
    await user.click(launchButton());
    expect(sent()).toMatchObject({
      audit_period: "FY2026",
      mask_terms: ["Acme, Inc.", "Zeus"],
      expected_account_id: ACCOUNT,
      aws_regions: ["us-east-1", "eu-west-1"],
      selected_tools: ["get_kms_key_rotation"],
    });
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it.each([
    ["AWS account ID", "1234", /has 12 digits/],
    ["AWS regions", "us-east", /is not an AWS region/],
    ["Terms to mask", "x".repeat(201), /longer than 200/],
  ])("blocks the launch on a bad %s, also when collapsed", async (label, value, problem) => {
    const { user } = await openForm();
    const field = screen.getByLabelText(label);
    await user.click(field);
    await user.paste(value);
    expect(screen.getByRole("alert")).toHaveTextContent(problem);
    expect(field).toHaveAttribute("aria-invalid", "true");
    expect(field).toHaveAccessibleDescription(problem);
    expect(launchButton()).toBeDisabled();
    await user.click(section());
    expect(section()).toHaveTextContent("Needs attention");
  });

  it("does not offer or send limits that an older server would ignore", async () => {
    mockedApi.config.mockResolvedValue({ demo_mode: false });
    const { user } = await openForm();
    for (const label of ["Terms to mask", "AWS account ID", "AWS regions"]) {
      expect(screen.queryByLabelText(label)).not.toBeInTheDocument();
    }
    expect(screen.getByText(/does not support all of these limits/)).toBeVisible();
    await user.click(launchButton());
    for (const field of LIMIT_FIELDS) expect(sent()).not.toHaveProperty(field);
  });

  it("says when masking is off or the server is in demo mode", async () => {
    mockedApi.config.mockResolvedValue({ ...CONFIG, demo_mode: true, mask_llm_prompts: "off" });
    await openForm();
    expect(screen.getByText(/these terms will not be masked/)).toBeVisible();
    expect(screen.getByText(/change nothing in the run/)).toBeVisible();
  });
});

describe("New Audit: the AWS account ID", () => {
  it("leaves the form and every cache when it is submitted", async () => {
    let fail!: (error: Error) => void;
    mockedApi.sessions.create.mockReturnValue(new Promise((_, reject) => (fail = reject)));
    const { user, client } = await openForm();
    await user.type(account(), ACCOUNT);
    await user.click(launchButton());
    expect(sent().expected_account_id).toBe(ACCOUNT);
    expect(account()).toHaveValue("");

    await act(async () => fail(new ApiError(422, "aws_regions is wrong")));
    const cached = client.getMutationCache().getAll().map((mutation) => mutation.state);
    expect(cached).toHaveLength(1);
    expect(JSON.stringify(cached)).not.toContain(ACCOUNT);
    expect(JSON.stringify({ ...localStorage, ...sessionStorage })).not.toContain(ACCOUNT);
    expect(await screen.findByText("Invalid input: aws_regions is wrong")).toBeVisible();
  });

  it("is asked for again after a failed launch, instead of dropping the check", async () => {
    mockedApi.sessions.create.mockRejectedValueOnce(new ApiError(500, "x"));
    const { user } = await openForm();
    await user.type(account(), ACCOUNT);
    await user.click(launchButton());
    expect(await screen.findByText(/The account ID is not kept after a launch/)).toBeVisible();
    expect(launchButton()).toBeDisabled();
    await user.type(account(), ACCOUNT);
    await user.click(launchButton());
    expect(sent(1).expected_account_id).toBe(ACCOUNT);
  });

  it("is still asked for when the form was closed during the launch", async () => {
    let fail!: (error: Error) => void;
    mockedApi.sessions.create.mockReturnValueOnce(new Promise((_, reject) => (fail = reject)));
    const { user } = await openForm();
    await user.type(account(), ACCOUNT);
    await user.click(launchButton());
    await user.keyboard("{Escape}");
    await act(async () => fail(new Error("no answer")));
    await user.click(screen.getByRole("button", { name: "New" }));
    expect(section()).toHaveAttribute("aria-expanded", "true");
    expect(launchButton()).toBeDisabled();
    await screen.findByLabelText("AWS regions"); // the config is loaded again
    await user.click(screen.getByRole("button", { name: "Go on without an account check" }));
    expect(account()).toHaveFocus();
    await user.click(launchButton());
    expect(sent(1)).not.toHaveProperty("expected_account_id");
    // Left out on purpose, so there is nothing to warn about.
    expect(screen.queryByText(/Setting the expected AWS account/)).not.toBeInTheDocument();
  });

  it("warns when the server launched the audit without recording it", async () => {
    mockedApi.sessions.create.mockResolvedValue({ session_id: "s1" } as never);
    const { user } = await openForm();
    await user.type(account(), ACCOUNT);
    await user.click(launchButton());
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("IAM: Setting the expected AWS account failed");
    expect(alert).toHaveTextContent("do not approve Gate 1; create the audit again");
    expect(alert).not.toHaveTextContent(ACCOUNT);
  });

  it("is asked for again when it was typed during a launch that then failed", async () => {
    let fail!: (error: Error) => void;
    mockedApi.sessions.create.mockReturnValueOnce(new Promise((_, reject) => (fail = reject)));
    const { user } = await openForm();
    await user.click(launchButton());
    await user.type(account(), ACCOUNT);
    await user.keyboard("{Escape}");
    await act(async () => fail(new Error("no answer")));
    await user.click(screen.getByRole("button", { name: "New" }));
    expect(await screen.findByText(/The account ID is not kept after a launch/)).toBeVisible();
    expect(launchButton()).toBeDisabled();
  });

  it("is not waived by typing and deleting after a failed launch", async () => {
    mockedApi.sessions.create.mockRejectedValueOnce(new ApiError(500, "x"));
    const { user } = await openForm();
    await user.type(account(), ACCOUNT);
    await user.click(launchButton());
    await screen.findByText(/The account ID is not kept after a launch/);
    await user.type(account(), "1{Backspace}");
    expect(screen.getByText(/The account ID is not kept after a launch/)).toBeVisible();
    expect(launchButton()).toBeDisabled();
    await user.click(screen.getByRole("button", { name: "Go on without an account check" }));
    expect(launchButton()).toBeEnabled();
  });

  it("is not waived by typing and deleting in a form opened again", async () => {
    let fail!: (error: Error) => void;
    mockedApi.sessions.create.mockReturnValueOnce(new Promise((_, reject) => (fail = reject)));
    const { user } = await openForm();
    await user.type(account(), ACCOUNT);
    await user.click(launchButton());
    await user.keyboard("{Escape}");
    await act(async () => fail(new Error("no answer")));
    await user.click(screen.getByRole("button", { name: "New" }));
    await screen.findByLabelText("AWS regions");
    await user.type(account(), "1{Backspace}");
    expect(launchButton()).toBeDisabled();
  });

  it("does not stay in a form that was open again when the launch succeeded", async () => {
    let succeed!: () => void;
    mockedApi.sessions.create.mockReturnValueOnce(
      new Promise((resolve) => (succeed = () => resolve({ session_id: "s1" } as never)))
    );
    const { user } = await openForm();
    await user.click(launchButton());
    await user.keyboard("{Escape}");
    await user.click(screen.getByRole("button", { name: "New" }));
    await user.click(section());
    await user.type(await screen.findByLabelText("AWS account ID"), ACCOUNT);
    await act(async () => succeed());
    expect(account()).toHaveValue("");
    // A new audit: nothing was sent, so emptying the field is enough again.
    await user.type(account(), "1{Backspace}");
    expect(screen.queryByText(/is not kept after a launch/)).not.toBeInTheDocument();
  });

  it("is not asked for again once its field was emptied", async () => {
    const { user } = await openForm();
    await user.type(account(), "12");
    expect(launchButton()).toBeDisabled();
    await user.clear(account());
    expect(launchButton()).toBeEnabled();
  });
});

describe("New Audit: the audit period", () => {
  const period = () => screen.getByRole("textbox", { name: /Audit period/ });

  it("is not cut when a long text is pasted, but blocks the launch", async () => {
    const { user } = await openForm();
    await user.click(period());
    await user.paste("x".repeat(201));
    expect(period()).toHaveValue("x".repeat(201));
    expect(screen.getByRole("alert")).toHaveTextContent(/at most 200 characters/i);
    expect(period()).toHaveAccessibleDescription(/at most 200 characters/i);
    expect(launchButton()).toBeDisabled();
    await user.type(period(), "{Backspace}");
    expect(launchButton()).toBeEnabled();
  });

  it("warns when the server launched the audit without recording it", async () => {
    mockedApi.sessions.create.mockResolvedValue({ session_id: "s1" } as never);
    const { user } = await openForm();
    await user.type(period(), "FY2026");
    await user.click(launchButton());
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "IAM: Setting the audit period failed"
    );
  });
});

describe("New Audit: the config changes while the form is open", () => {
  const [s3, kms] = CONFIG.available_tools!;
  /** As a refetch on window focus does. */
  const change = (client: QueryClient, config: AppConfig) =>
    act(async () => {
      mockedApi.config.mockResolvedValue(config);
      await client.refetchQueries({ queryKey: ["config"] });
      await new Promise((resolve) => setTimeout(resolve)); // observers are told in a timeout
    });

  it("blocks the launch when the only ticked tool is no longer offered", async () => {
    const { user, client } = await openForm();
    await user.click(screen.getByRole("checkbox", { name: /KMS/ }));
    await change(client, { ...CONFIG, available_tools: [s3] });
    expect(screen.getByRole("alert")).toHaveTextContent(
      "No longer offered by this server: get_kms_key_rotation"
    );
    expect(launchButton()).toBeDisabled();
    await user.click(section());
    expect(screen.getByRole("alert")).toHaveTextContent(/No longer offered/);
    await user.click(section());

    await user.click(screen.getByRole("checkbox", { name: "get_kms_key_rotation" }));
    expect(section()).toHaveFocus();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    await user.click(launchButton());
    expect(sent()).not.toHaveProperty("selected_tools");
  });

  it("does not send the rest of a selection that lost a tool", async () => {
    const { user, client } = await openForm();
    await user.click(screen.getByRole("checkbox", { name: /KMS/ }));
    await user.click(screen.getByRole("checkbox", { name: /S3/ }));
    await change(client, { ...CONFIG, available_tools: [s3] });
    expect(launchButton()).toBeDisabled();
    await change(client, { ...CONFIG, available_tools: [s3, kms] });
    await user.click(launchButton());
    expect(sent().selected_tools?.toSorted()).toEqual([kms.id, s3.id]);
  });

  it.each([
    ["Terms to mask", "Zeus"],
    ["AWS account ID", ACCOUNT],
    ["AWS regions", "us-east-1"],
  ])("blocks the launch when %s is no longer supported, until it is cleared", async (label, value) => {
    const { user, client } = await openForm();
    await user.type(screen.getByLabelText(label), value);
    await change(client, { demo_mode: false });
    expect(screen.getByRole("alert")).toHaveTextContent("This server does not support this limit.");
    expect(screen.getByLabelText(label)).toHaveValue(value);
    expect(launchButton()).toBeDisabled();

    await user.clear(screen.getByLabelText(label));
    expect(screen.queryByLabelText(label)).not.toBeInTheDocument();
    expect(section()).toHaveFocus();
    await user.click(launchButton());
    for (const field of LIMIT_FIELDS) expect(sent()).not.toHaveProperty(field);
  });
});
