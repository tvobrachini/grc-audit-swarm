import { useId, useRef, useState, type ReactNode } from "react";
import { ChevronDown, ChevronRight } from "lucide-react";
import type { AppConfig } from "@/api/client";
import type { ScopeLimits } from "@/hooks/useScopeLimits";

const INPUT =
  "w-full rounded-lg border border-[var(--color-border)] bg-[var(--color-bg-elevated)] px-3 py-2 text-sm text-[var(--color-text-primary)] placeholder-[var(--color-text-muted)] outline-none focus:border-violet-500";
const LABEL = "mb-1 block text-xs font-medium text-[var(--color-text-secondary)]";
const HELP = "mt-1 text-[11px] text-[var(--color-text-muted)]";

/** The help text of a field, with the problem above it if there is one. */
function Help({ id, problem, children }: { id: string; problem: ReactNode; children: ReactNode }) {
  return (
    <div id={id}>
      {problem && (
        <p role="alert" className="mt-1 text-[11px] text-red-400">
          {problem}
        </p>
      )}
      <p className={HELP}>{children}</p>
    </div>
  );
}

/** The collapsed "Scope and data limits" section of the New Audit form. */
export function ScopeLimitsFields({
  limits,
  config,
}: {
  limits: ScopeLimits;
  config: AppConfig | undefined;
}) {
  const id = useId();
  const { tools, problems } = limits;
  // Open from the start when the account ID has to be entered again.
  const [open, setOpen] = useState(limits.accountIdEntered);
  const toggleRef = useRef<HTMLButtonElement>(null);
  const accountRef = useRef<HTMLInputElement>(null);
  // A field that is not supported goes away once it is cleared.
  const showTerms = limits.canMask || limits.maskText !== "";
  const showAccount = tools || limits.accountId !== "" || problems.accountId;
  const showRegions = tools || limits.regionText !== "";
  const showTools = tools || limits.checkedTools.length > 0;
  /** Keeps the keyboard focus in the form when the field in use goes away. */
  const keepFocus = (stays: boolean) => {
    if (!stays) toggleRef.current?.focus();
  };
  const offered: { id: string; label?: string; regional?: boolean }[] = [
    ...(tools ?? []),
    ...limits.lostTools.map((lost) => ({ id: lost })),
  ];
  const Chevron = open ? ChevronDown : ChevronRight;

  return (
    <div className="rounded-lg border border-[var(--color-border)] bg-[var(--color-bg-base)]">
      <button
        ref={toggleRef}
        type="button"
        aria-expanded={open}
        aria-controls={open ? `${id}-section` : undefined}
        onClick={() => setOpen(!open)}
        className="flex w-full items-center gap-2 rounded-lg p-3 text-left text-xs font-medium text-[var(--color-text-primary)] hover:bg-[var(--color-bg-elevated)]"
      >
        <Chevron size={14} className="shrink-0 text-[var(--color-text-muted)]" />
        <span className="flex-1">Scope and data limits (optional)</span>
        {limits.blocked ? (
          <span className="text-[11px] text-red-400">Needs attention</span>
        ) : (
          limits.setCount > 0 && (
            <span className="text-[11px] text-violet-400">{limits.setCount} set</span>
          )
        )}
      </button>

      {!open && limits.blocked && (
        <p role="alert" className="px-3 pb-3 text-[11px] text-red-400">
          {Object.values(problems).find(Boolean)}
        </p>
      )}

      {open && (
        <div id={`${id}-section`} className="space-y-4 px-3 pb-3">
          {config?.demo_mode && (
            <p className="text-[11px] text-amber-400">
              Demo mode uses prepared data: these limits are recorded with the audit but
              change nothing in the run.
            </p>
          )}

          {showTerms && (
            <div>
              <label htmlFor={`${id}-terms`} className={LABEL}>
                Terms to mask
              </label>
              <textarea
                id={`${id}-terms`}
                value={limits.maskText}
                onChange={(e) => {
                  limits.setMaskText(e.target.value);
                  keepFocus(limits.canMask || e.target.value !== "");
                }}
                rows={3}
                aria-invalid={problems.terms ? true : undefined}
                aria-describedby={`${id}-terms-help`}
                placeholder={"One per line, e.g.\nAcme, Inc."}
                className={`resize-none ${INPUT}`}
              />
              <Help id={`${id}-terms-help`} problem={problems.terms}>
                Replaced by placeholders in the prompts sent to the AI model, as whole words
                in any letter case. The terms themselves are stored with the audit.
              </Help>
              {config?.mask_llm_prompts === "off" && (
                <p className="mt-1 text-[11px] text-amber-400">
                  Masking is turned off on this server: these terms will not be masked.
                </p>
              )}
            </div>
          )}

          {showAccount && (
            <div>
              <label htmlFor={`${id}-account`} className={LABEL}>
                AWS account ID
              </label>
              <input
                ref={accountRef}
                id={`${id}-account`}
                type="text"
                inputMode="numeric"
                autoComplete="off"
                value={limits.accountId}
                onChange={(e) => {
                  limits.setAccountId(e.target.value);
                  keepFocus(tools !== null || limits.mustWaive || e.target.value !== "");
                }}
                aria-invalid={problems.accountId ? true : undefined}
                aria-describedby={`${id}-account-help`}
                placeholder="12 digits"
                className={INPUT}
              />
              <Help
                id={`${id}-account-help`}
                problem={
                  limits.canWaiveAccountId ? (
                    <>
                      {problems.accountId}{" "}
                      <button
                        type="button"
                        onClick={() => {
                          limits.waiveAccountId();
                          if (tools) accountRef.current?.focus();
                          else keepFocus(false);
                        }}
                        className="text-violet-400 hover:underline"
                      >
                        Go on without an account check
                      </button>
                    </>
                  ) : (
                    problems.accountId
                  )
                }
              >
                Fieldwork stops if the server&apos;s AWS credentials or its scanner file
                are for another account, or if the credentials cannot be checked. Only a
                fingerprint of the ID is stored. Empty: no account is required.
              </Help>
            </div>
          )}

          {showRegions && (
            <div>
              <label htmlFor={`${id}-regions`} className={LABEL}>
                AWS regions
              </label>
              <input
                id={`${id}-regions`}
                type="text"
                autoComplete="off"
                spellCheck={false}
                value={limits.regionText}
                onChange={(e) => {
                  limits.setRegionText(e.target.value);
                  keepFocus(tools !== null || e.target.value !== "");
                }}
                aria-invalid={problems.regions ? true : undefined}
                aria-describedby={`${id}-regions-help`}
                placeholder="e.g. us-east-1, eu-west-1"
                className={INPUT}
              />
              <Help id={`${id}-regions-help`} problem={problems.regions}>
                Where the tools marked &quot;by region&quot; read; the others are not
                affected. Not a strict limit: the CloudTrail check can also read a
                trail&apos;s home region. Empty: the server&apos;s default region.
              </Help>
            </div>
          )}

          {showTools && (
            <fieldset aria-describedby={`${id}-tools-help`}>
              <legend className={LABEL}>Evidence tools</legend>
              <div className="grid gap-x-3 gap-y-1.5 sm:grid-cols-2">
                {offered.map((tool) => (
                  <label
                    key={tool.id}
                    className="flex items-start gap-2 text-[11px] text-[var(--color-text-secondary)]"
                  >
                    <input
                      type="checkbox"
                      checked={limits.checkedTools.includes(tool.id)}
                      onChange={() => {
                        limits.toggleTool(tool.id);
                        keepFocus(!limits.lostTools.includes(tool.id));
                      }}
                      className="mt-0.5 accent-violet-600"
                    />
                    <span>
                      {tool.label || tool.id}{" "}
                      {tool.regional && (
                        <span className="whitespace-nowrap text-[var(--color-text-muted)]">
                          (by region)
                        </span>
                      )}
                    </span>
                  </label>
                ))}
              </div>
              <Help id={`${id}-tools-help`} problem={problems.tools}>
                Fieldwork can use only the ticked tools. None ticked: all of them.
              </Help>
            </fieldset>
          )}

          {!(limits.canMask && tools) && (
            <p className={HELP}>
              {config
                ? "This server does not support all of these limits; the others are not shown."
                : "The server's settings are not loaded, so limits cannot be set."}
            </p>
          )}
        </div>
      )}
    </div>
  );
}
