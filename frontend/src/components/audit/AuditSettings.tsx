import type { SessionDetail } from "@/api/client";

/** A setting as stored: an older server leaves it out, and a damaged audit can
 * hold anything. `empty` is what an empty value means. */
function textSetting(value: unknown, empty: string): string {
  if (value === undefined || value === null) return "Not recorded";
  if (typeof value !== "string") return "Unreadable";
  return value.trim() || empty;
}

function listSetting(
  value: unknown,
  empty: string,
  show = (items: string[]) => items.join(", ")
): string {
  if (value === undefined || value === null) return "Not recorded";
  if (!Array.isArray(value) || value.some((item) => typeof item !== "string")) {
    return "Unreadable";
  }
  return value.length > 0 ? show(value) : empty;
}

/** The period and limits the audit was created with, and the AWS account seen
 * in fieldwork. The masked terms are counted, not shown. */
export function AuditSettings({ session }: { session: SessionDetail }) {
  // Expected and looked for, but fieldwork could not tell or found another one.
  const checked =
    Boolean(session.expected_account_fingerprint) &&
    session.approval_trail.some((e) => e?.action === "aws_account_checked");
  const settings = [
    ["Audit period", textSetting(session.audit_period, "Not recorded")],
    ["AWS regions", listSetting(session.aws_regions, "Server default")],
    ["Tools", listSetting(session.selected_tools, "All")],
    ["Masked terms", listSetting(session.mask_terms, "None", (terms) => `${terms.length}`)],
    ["Expected AWS account", textSetting(session.expected_account_fingerprint, "Not set")],
    [
      "Observed AWS account",
      textSetting(
        session.aws_account_fingerprint,
        checked ? "Not established" : "Not recorded"
      ),
    ],
  ];
  return (
    <dl
      aria-label="Audit settings"
      className="flex flex-wrap gap-x-5 gap-y-1 border-b border-[var(--color-border)] px-6 py-2 text-[11px]"
    >
      {settings.map(([label, value]) => (
        <div key={label} className="flex min-w-0 gap-1.5">
          <dt className="shrink-0 text-[var(--color-text-muted)]">{label}</dt>
          <dd className="min-w-0 break-words text-[var(--color-text-secondary)]">{value}</dd>
        </div>
      ))}
    </dl>
  );
}
