import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { api, describeError, setReviewerToken } from "./client";

function okResponse(body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { "Content-Type": "application/json" },
  });
}

describe("reviewer token header", () => {
  let fetchMock: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    fetchMock = vi.fn().mockResolvedValue(okResponse({}));
    vi.stubGlobal("fetch", fetchMock);
    setReviewerToken("");
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    setReviewerToken("");
  });

  it("is omitted from a decision request when no token is set", async () => {
    await api.sessions.decisions.record("s1", {
      decision_type: "sign_off",
      subject_id: "CTRL-001",
      decided_by: "M. Alvarez",
    });

    const [, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    const headers = init.headers as Record<string, string>;
    expect(headers["X-Reviewer-Token"]).toBeUndefined();
  });

  it("is sent on a decision request once the reviewer has a token", async () => {
    setReviewerToken("secret-token");

    await api.sessions.decisions.record("s1", {
      decision_type: "sign_off",
      subject_id: "CTRL-001",
      decided_by: "M. Alvarez",
    });

    const [, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    const headers = init.headers as Record<string, string>;
    expect(headers["X-Reviewer-Token"]).toBe("secret-token");
  });

  it("sends deleted_by and the token when deleting a draft", async () => {
    setReviewerToken("secret-token");

    await api.sessions.delete("s1", "M. Alvarez");

    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toContain("/api/sessions/s1?deleted_by=M.%20Alvarez");
    expect(init.method).toBe("DELETE");
    const headers = init.headers as Record<string, string>;
    expect(headers["X-Reviewer-Token"]).toBe("secret-token");
  });

  it("is sent on a gate-approval request once the reviewer has a token", async () => {
    setReviewerToken("secret-token");

    await api.sessions.approve("s1", 2, "M. Alvarez");

    const [, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    const headers = init.headers as Record<string, string>;
    expect(headers["X-Reviewer-Token"]).toBe("secret-token");
  });

  it("is sent when creating an audit once the reviewer has a token", async () => {
    setReviewerToken("secret-token");

    await api.sessions.create({
      theme: "IAM",
      business_context: "ctx",
      frameworks: [],
      prepared_by: "J. Rivera",
    });

    const [, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    const headers = init.headers as Record<string, string>;
    expect(headers["X-Reviewer-Token"]).toBe("secret-token");
  });

  it("stores the token in sessionStorage only, never localStorage", () => {
    setReviewerToken("secret-token");
    expect(sessionStorage.getItem("grc.reviewerToken")).toBe("secret-token");
    expect(localStorage.getItem("grc.reviewerToken")).toBeNull();
  });

  it("omits self-review FormData fields from createWithDocument when off", async () => {
    const file = new File(["scope text"], "scope.txt", { type: "text/plain" });
    await api.sessions.createWithDocument(
      {
        theme: "IAM",
        business_context: "ctx",
        frameworks: ["COSO 2013"],
        prepared_by: "J. Rivera",
      },
      file
    );

    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe("/api/sessions/with-document");
    const form = init.body as FormData;
    expect(form.has("self_review")).toBe(false);
    expect(form.has("self_review_reason")).toBe(false);
  });

  it("appends self_review and self_review_reason to createWithDocument FormData when on", async () => {
    const file = new File(["scope text"], "scope.txt", { type: "text/plain" });
    await api.sessions.createWithDocument(
      {
        theme: "IAM",
        business_context: "ctx",
        frameworks: ["COSO 2013"],
        prepared_by: "J. Rivera",
        self_review: true,
        self_review_reason: "Sole practitioner.",
      },
      file
    );

    const [, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    const form = init.body as FormData;
    expect(form.get("self_review")).toBe("true");
    expect(form.get("self_review_reason")).toBe("Sole practitioner.");
  });

  it("omits scope_no_client_data_confirmed from createWithDocument FormData when unset", async () => {
    const file = new File(["scope text"], "scope.txt", { type: "text/plain" });
    await api.sessions.createWithDocument(
      {
        theme: "IAM",
        business_context: "ctx",
        frameworks: ["COSO 2013"],
        prepared_by: "J. Rivera",
      },
      file
    );

    const [, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    const form = init.body as FormData;
    expect(form.has("scope_no_client_data_confirmed")).toBe(false);
  });

  it("appends scope_no_client_data_confirmed=true to createWithDocument FormData when true", async () => {
    const file = new File(["scope text"], "scope.txt", { type: "text/plain" });
    await api.sessions.createWithDocument(
      {
        theme: "IAM",
        business_context: "ctx",
        frameworks: ["COSO 2013"],
        prepared_by: "J. Rivera",
        scope_no_client_data_confirmed: true,
      },
      file
    );

    const [, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    const form = init.body as FormData;
    expect(form.get("scope_no_client_data_confirmed")).toBe("true");
  });

  it("appends scope_no_client_data_confirmed=false to createWithDocument FormData when false", async () => {
    const file = new File(["scope text"], "scope.txt", { type: "text/plain" });
    await api.sessions.createWithDocument(
      {
        theme: "IAM",
        business_context: "ctx",
        frameworks: ["COSO 2013"],
        prepared_by: "J. Rivera",
        scope_no_client_data_confirmed: false,
      },
      file
    );

    const [, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    const form = init.body as FormData;
    expect(form.get("scope_no_client_data_confirmed")).toBe("false");
  });

  it("sends the audit limits to createWithDocument, lists as repeated fields", async () => {
    const file = new File(["scope text"], "scope.txt", { type: "text/plain" });
    const body = { theme: "IAM", business_context: "", frameworks: [], prepared_by: "J. Rivera" };
    fetchMock.mockImplementation(async () => okResponse({}));
    await api.sessions.createWithDocument(body, file);
    await api.sessions.createWithDocument(
      {
        ...body,
        audit_period: "2026",
        mask_terms: ["Acme, Inc.", "Zeus"],
        expected_account_id: "123456789012",
        aws_regions: ["us-east-1", "eu-west-1"],
        selected_tools: ["list_public_s3_buckets"],
      },
      file
    );

    const [without, form] = fetchMock.mock.calls.map(([, init]) => init.body as FormData);
    expect([...without.keys()]).toEqual(["theme", "business_context", "prepared_by", "document"]);
    expect(form.getAll("audit_period")).toEqual(["2026"]);
    expect(form.getAll("mask_terms")).toEqual(["Acme, Inc.", "Zeus"]);
    expect(form.getAll("expected_account_id")).toEqual(["123456789012"]);
    expect(form.getAll("aws_regions")).toEqual(["us-east-1", "eu-west-1"]);
    expect(form.getAll("selected_tools")).toEqual(["list_public_s3_buckets"]);
  });
});

describe("a 409 answer", () => {
  afterEach(() => vi.unstubAllGlobals());

  async function shown(body: string, statusText = "Conflict") {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response(body, { status: 409, statusText }))
    );
    return describeError(await api.sessions.approve("s1", 1, "M. Alvarez").catch((e) => e));
  }

  it.each([
    "Nothing was changed. The approval trail does not verify (broken): Entry 2 was edited.",
    "Cannot change the audit while a phase runs (status=RUNNING_PHASE_1)",
    "This audit can only be viewed: its stored racm_plan cannot be read.",
  ])("shows the reason of the server and nothing before it: %s", async (detail) => {
    expect(await shown(JSON.stringify({ detail }))).toBe(detail);
  });

  it.each(["", "{}", JSON.stringify({ detail: "" })])(
    "says what a refusal without a reason means: %s",
    async (body) => {
      expect(await shown(body)).toMatch(/^Not possible in the current state — the audit may/);
    }
  );
});
