import { beforeEach, describe, expect, it, vi } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { makeEffective, makeSession, renderWithClient } from "@/test/testUtils";
import { api, ApiError, type EvidenceRecord } from "@/api/client";
import { EvidenceVaultPane } from "@/components/inspector/EvidenceVaultPane";
import { InspectorPanel } from "@/components/layout/InspectorPanel";
import { ExportBar } from "./ExportBar";
import { FindingsBoard } from "./FindingsBoard";
import { OpenEvidenceRecord } from "./EvidenceRecord";
import { WeakEvidence } from "./WeakEvidence";

vi.mock("@/api/client", async () => {
  const actual = await vi.importActual<typeof import("@/api/client")>("@/api/client");
  return { ...actual, api: { ...actual.api, evidence: { verify: vi.fn(), get: vi.fn() } } };
});

const getRecord = vi.mocked(api.evidence.get);
const scrollIntoView = vi.fn();

const TEXT = [
  "{",
  '  "Bucket": "<img src=x onerror=alert(1)>",',
  '  "Verdict": "PUBLIC",',
  '  "AclError": "AccessDenied",',
  '  "PolicyError": "AccessDenied",',
  '  "Region": "us-east-1"',
  "}",
].join("\n");
const QUOTE = '"Verdict": "PUBLIC"';

function record(overrides: Partial<EvidenceRecord> = {}): EvidenceRecord {
  return {
    vault_id: "vault-1",
    verified: true,
    problem: null,
    text: TEXT,
    source: "aws.s3.list_public_buckets",
    operation: "s3:ListBuckets",
    region: "us-east-1",
    collected_at: "2026-01-02T03:04:05+00:00",
    caller_identity: "arn:aws:iam::[REDACTED]:user/auditor",
    collection_status: "partial",
    failed_lines: [[4, 5]],
    digest: "abc123",
    digest_algorithm: "sha256",
    citations: [
      { control_id: "CTRL-001", quote: QUOTE, quote_lines: [[3, 3]] },
      { control_id: "CTRL-002", quote: "never collected", quote_lines: [] },
    ],
    ...overrides,
  };
}

const finding = {
  control_id: "CTRL-001",
  vault_id_reference: "vault-1",
  exact_quote_from_evidence: QUOTE,
  tod_conclusion: "Effective",
  toe_conclusion: "Exceptions noted",
  result: "Exception",
  test_conclusion: "One bucket is public.",
};

function session(status = "WAITING_HUMAN_GATE_2") {
  return makeSession({
    status,
    phase: status === "WAITING_HUMAN_GATE_2" ? 2 : 3,
    working_papers: { findings: [finding] },
    effective: makeEffective(),
  });
}

async function open(quote = QUOTE, controlId = "CTRL-001") {
  const user = userEvent.setup();
  renderWithClient(
    <OpenEvidenceRecord sessionId="s1" vaultId="vault-1" controlId={controlId} quote={quote} />
  );
  await user.click(screen.getByRole("button", { name: "Open evidence record" }));
  return { user, dialog: await screen.findByRole("dialog", { name: "Evidence record" }) };
}

beforeEach(() => {
  getRecord.mockReset().mockResolvedValue(record());
  vi.mocked(api.evidence.verify).mockResolvedValue({ vault_id: "vault-1", verified: true });
  // Current browsers return a promise, which an effect must not pass on.
  scrollIntoView.mockReset().mockResolvedValue(undefined);
  Element.prototype.scrollIntoView = scrollIntoView;
});

describe("evidence record", () => {
  it("shows the text as text, the collection details and the digest check", async () => {
    const { dialog } = await open();
    const text = await within(dialog).findByRole("region", { name: "Evidence text" });
    expect(getRecord).toHaveBeenCalledWith("s1", "vault-1");
    expect(text).toHaveTextContent("<img src=x onerror=alert(1)>");
    expect(dialog.querySelector("img")).toBeNull();
    for (const value of [
      "vault-1",
      "aws.s3.list_public_buckets",
      "s3:ListBuckets",
      "us-east-1",
      "2026-01-02 03:04:05 UTC",
      "arn:aws:iam::[REDACTED]:user/auditor",
      "partial",
      "abc123 (sha256)",
    ]) {
      expect(within(dialog).getByText(value)).toBeVisible();
    }
    expect(within(dialog).getByText(/matches its digest now/)).toBeVisible();
  });

  it("highlights the quote, says where it is and scrolls to it", async () => {
    const { user, dialog } = await open();
    const mark = await waitFor(() => {
      const found = dialog.querySelector("mark");
      expect(found).not.toBeNull();
      return found!;
    });
    expect(mark).toHaveTextContent(`(quote starts: ${QUOTE} quote ends)`);
    expect(dialog.querySelectorAll("mark")).toHaveLength(1);
    expect(scrollIntoView.mock.contexts[0]).toBe(mark);
    expect(within(dialog).getByText(/Quote cited by CTRL-001: line 3/)).toBeVisible();
    expect(within(dialog).getByText(/Also cited by CTRL-002/)).toBeVisible();
    await user.click(within(dialog).getByRole("button", { name: "Go to quote" }));
    expect(scrollIntoView).toHaveBeenCalledTimes(2);
  });

  it("highlights a quote over several lines and each place it occurs", async () => {
    const quote = 'one": 1,\n  "two';
    const text = ['  "one": 1,', '  "two": 2', '  "one": 1,', '  "two": 2'].join("\n");
    getRecord.mockResolvedValue(
      record({
        text,
        failed_lines: [],
        citations: [{ control_id: "CTRL-001", quote, quote_lines: [[1, 2], [3, 4]] }],
      })
    );
    const { dialog } = await open(quote);
    await within(dialog).findByText(/lines 1-2, 3-4/);
    const marks = [...dialog.querySelectorAll("mark")].map((m) => m.textContent);
    expect(marks).toEqual([
      '(quote starts: one": 1,',
      '  "two quote ends)',
      '(quote starts: one": 1,',
      '  "two quote ends)',
    ]);
  });

  it.each([`${QUOTE}\n`, `\n${QUOTE}`])("highlights only the text of %j", async (quote) => {
    getRecord.mockResolvedValue(
      record({ citations: [{ control_id: "CTRL-001", quote, quote_lines: [[3, 3]] }] })
    );
    const { dialog } = await open(quote);
    await within(dialog).findByText(/Quote cited by CTRL-001: line 3/);
    expect(dialog.querySelector("mark")).toHaveTextContent(
      `(quote starts: ${QUOTE} quote ends)`
    );
    expect(dialog.querySelector("mark")!.previousSibling).toHaveTextContent("");
    expect(dialog.querySelector("mark")!.nextSibling).toHaveTextContent(",");
  });

  it.each([
    ["LF", "", "\n"],
    ["CRLF", "\r", "\r\n"],
  ])(
    "highlights the line-ending match when the quote ends with %s",
    async (_label, cr, eol) => {
      const line = `  "Verdict": "PUBLIC", "Verdict": "PUBLIC"${cr}`;
      const quote = `${QUOTE}${eol}`;
      getRecord.mockResolvedValue(
        record({
          text: `${line}\nother`,
          failed_lines: [],
          citations: [{ control_id: "CTRL-001", quote, quote_lines: [[1, 1]] }],
        })
      );
      const { dialog } = await open(quote);
      await within(dialog).findByText(/Quote cited by CTRL-001: line 1/);
      const marks = dialog.querySelectorAll("mark");
      expect(marks).toHaveLength(1);
      expect(marks[0].previousSibling?.textContent).toBe('  "Verdict": "PUBLIC", ');
      expect(marks[0].textContent).toBe(`(quote starts: ${QUOTE} quote ends)`);
      expect(marks[0].nextSibling?.textContent ?? "").toBe(cr);
      expect(dialog.querySelector('[data-line="1"]')?.textContent).toBe(
        `  "Verdict": "PUBLIC", (quote starts: ${QUOTE} quote ends)${cr}`
      );
    }
  );

  it("does not duplicate text or React keys when WHOLE_LINES matches overlap", async () => {
    const consoleError = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      const text = ["  [FAIL] check", "  [FAIL] check", "  [FAIL] check"].join("\n");
      const quote = "[FAIL] check\n[FAIL] check";
      getRecord.mockResolvedValue(
        record({
          text,
          failed_lines: [],
          citations: [{ control_id: "CTRL-001", quote, quote_lines: [[1, 2], [2, 3]] }],
        })
      );
      const { dialog } = await open(quote);
      await within(dialog).findByText(/lines 1-2, 2-3/);
      const line2 = dialog.querySelector('[data-line="2"]')!;
      expect(line2.querySelectorAll("mark")).toHaveLength(1);
      expect(line2.textContent).toBe("(quote starts:   [FAIL] check quote ends)");
      expect(consoleError).not.toHaveBeenCalled();
    } finally {
      consoleError.mockRestore();
    }
  });

  it("marks the lines that rest on a failed read in words", async () => {
    const { dialog } = await open();
    const failed = await within(dialog).findByRole("group", {
      name: "Lines 4-5: not evidence, a read failed",
    });
    expect(failed).toHaveTextContent("AclError");
    expect(failed.querySelector("[data-line]")).toHaveAttribute("data-line", "4");
    expect(failed).toHaveTextContent("PolicyError");
    expect(failed).not.toHaveTextContent("Verdict");
    expect(within(failed).getByText("Lines 4-5: not evidence, a read failed")).toBeVisible();
  });

  it("says when the quote does not verify in the record", async () => {
    const { dialog } = await open("never collected", "CTRL-002");
    expect(
      await within(dialog).findByText(/The quote cited by CTRL-002 does not verify/)
    ).toBeVisible();
    expect(dialog.querySelector("mark")).toBeNull();
    expect(within(dialog).queryByRole("button", { name: "Go to quote" })).toBeNull();
  });

  it("shows no text for a record that does not verify", async () => {
    getRecord.mockResolvedValue(
      record({
        verified: false,
        problem: "its digest is missing or does not match its content",
        text: null,
        failed_lines: [],
        citations: [{ control_id: "CTRL-001", quote: QUOTE, quote_lines: [] }],
      })
    );
    const { dialog } = await open();
    expect(await within(dialog).findByRole("alert")).toHaveTextContent(
      "This record does not verify: its digest is missing or does not match its content."
    );
    expect(within(dialog).queryByRole("region", { name: "Evidence text" })).toBeNull();
  });

  it("shows an older record without collection details", async () => {
    getRecord.mockResolvedValue(
      record({
        operation: null,
        region: null,
        caller_identity: null,
        collection_status: null,
        collected_at: null,
      })
    );
    const { dialog } = await open();
    await within(dialog).findByRole("region", { name: "Evidence text" });
    expect(within(dialog).getAllByText("not recorded")).toHaveLength(5);
  });

  it("lists the regions of a record that covers several", async () => {
    getRecord.mockResolvedValue(record({ region: null, regions: ["us-east-1", "eu-west-1"] }));
    const { dialog } = await open();
    expect(await within(dialog).findByText("us-east-1, eu-west-1")).toBeVisible();
    expect(within(dialog).queryByText("not recorded")).not.toBeInTheDocument();
  });

  it("does not crash on damaged regions", async () => {
    getRecord.mockResolvedValue(record({ region: null, regions: "us-east-1" as never }));
    const { dialog } = await open();
    expect(await within(dialog).findByText("not recorded")).toBeVisible();
  });

  it("tells a missing record from a failed request", async () => {
    getRecord.mockRejectedValue(new ApiError(404, "Evidence record not found"));
    const { user, dialog } = await open();
    expect(
      await within(dialog).findByText("The vault has no record with this ID for this audit.")
    ).toBeVisible();
    await user.click(within(dialog).getByRole("button", { name: "Close" }));

    getRecord.mockRejectedValueOnce(new ApiError(500, "x")).mockResolvedValue(record());
    await user.click(screen.getByRole("button", { name: "Open evidence record" }));
    await user.click(await screen.findByRole("button", { name: "Retry" }));
    expect(await screen.findByRole("region", { name: "Evidence text" })).toBeVisible();
  });

  it("keeps Tab inside, closes on Escape and gives focus back", async () => {
    const { user, dialog } = await open();
    const text = await within(dialog).findByRole("region", { name: "Evidence text" });
    const close = within(dialog).getByRole("button", { name: "Close" });
    expect(close).toHaveFocus();
    await user.tab({ shift: true });
    expect(text).toHaveFocus();
    await user.tab();
    expect(close).toHaveFocus();
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(screen.getByRole("button", { name: "Open evidence record" })).toHaveFocus();
  });

  it("adds no more than one element per line, and highlights only some of very many places", async () => {
    const lines = Array.from({ length: 5_000 }, (_, i) => `  "UserName": "user-${i}",`);
    getRecord.mockResolvedValue(
      record({
        text: lines.join("\n"),
        failed_lines: [],
        citations: [
          {
            control_id: "CTRL-001",
            quote: '"UserName"',
            quote_lines: lines.map((_, i) => [i + 1, i + 1]),
          },
        ],
      })
    );
    const { dialog } = await open('"UserName"');
    const text = await within(dialog).findByRole("region", { name: "Evidence text" });
    expect(text).toHaveTextContent("user-4999");
    expect(text.querySelectorAll("*").length).toBeLessThan(5_200);
    expect(
      within(dialog).getByText(/and 4950 more.*the first 50 are highlighted/)
    ).toBeVisible();
  });
});

describe("where the record can be opened", () => {
  it("from the finding card at Gate 2", async () => {
    const user = userEvent.setup();
    renderWithClient(<FindingsBoard session={session()} />);
    await user.click(screen.getByRole("button", { name: "Open evidence record" }));
    expect(await screen.findByRole("region", { name: "Evidence text" })).toBeVisible();
  });

  it("from the vault pane", async () => {
    const user = userEvent.setup();
    renderWithClient(<EvidenceVaultPane session={session()} />);
    await user.click(screen.getByRole("button", { name: "Open evidence record" }));
    expect(await screen.findByRole("region", { name: "Evidence text" })).toBeVisible();
  });

  it.each(["WAITING_HUMAN_GATE_3", "COMPLETED"])("from the side panel at %s", async (status) => {
    const user = userEvent.setup();
    renderWithClient(<InspectorPanel session={session(status)} events={[]} />);
    await user.click(screen.getByRole("button", { name: "Vault" }));
    expect(screen.getByRole("button", { name: "Open evidence record" })).toBeVisible();
  });

  it("from the weak evidence list at Gate 3", async () => {
    vi.mocked(api.evidence.verify).mockResolvedValue({ vault_id: "vault-1", verified: false });
    const user = userEvent.setup();
    renderWithClient(
      <WeakEvidence session={session("WAITING_HUMAN_GATE_3")} onOpenFinding={vi.fn()} />
    );
    await user.click(
      await screen.findByRole("button", { name: "Open the evidence record of CTRL-001" })
    );
    expect(await screen.findByRole("dialog", { name: "Evidence record" })).toBeVisible();
  });

  it("not for a finding without a vault ID", () => {
    const untested = { ...finding, vault_id_reference: "", result: "Not tested" };
    renderWithClient(
      <FindingsBoard
        session={{ ...session(), working_papers: { findings: [untested] } }}
      />
    );
    expect(screen.queryByRole("button", { name: "Open evidence record" })).toBeNull();
  });

  it("shows empty state in the vault pane when working_papers.findings is not an array", () => {
    renderWithClient(
      <EvidenceVaultPane
        session={{ ...session(), working_papers: { findings: "not-a-list" } }}
      />
    );
    expect(
      screen.getByText("Evidence records appear here once fieldwork has produced working papers.")
    ).toBeVisible();
  });
});

it("offers the evidence file with a word on what is in it", async () => {
  const save = vi.spyOn(api.sessions, "export").mockResolvedValue();
  const user = userEvent.setup();
  renderWithClient(<ExportBar session={session()} />);
  const button = screen.getByRole("button", { name: "Evidence (.zip)" });
  expect(button).toHaveAccessibleDescription("The evidence file contains client data.");
  await user.click(button);
  expect(save).toHaveBeenCalledWith("s1", "evidence.zip");
});
