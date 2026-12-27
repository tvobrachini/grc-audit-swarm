import { useState } from "react";
import type { AppConfig } from "@/api/client";
import {
  accountIdProblem,
  availableTools,
  maskTermsProblem,
  parseMaskTerms,
  parseRegions,
  regionsProblem,
} from "@/api/auditScope";
import { useDraft } from "@/hooks/unsavedWork";

/** The optional limits of a new audit. `draftKey` is the prefix of the form's
 * drafts. The account ID is never a draft: it leaves the form when submitted or
 * closed, and the draft `accountIdEnteredKey` only says that there was one, so
 * that a second try cannot go out without the account check by accident.
 *
 * The config can change while the form is open. A limit that was filled in and
 * is no longer supported blocks the launch until it is removed: it is never
 * left out, or sent in part. */
export function useScopeLimits(
  draftKey: string,
  config: AppConfig | undefined,
  launching: boolean
) {
  const accountIdEnteredKey = `${draftKey}accountIdEntered`;
  const [maskText, setMaskText] = useDraft(`${draftKey}maskTerms`, "");
  const [regionText, setRegionText] = useDraft(`${draftKey}regions`, "");
  const [checkedTools, setCheckedTools] = useDraft<string[]>(`${draftKey}tools`, []);
  const [typedAccountId, setAccountId] = useState("");
  const [accountIdEntered, setAccountIdEntered] = useDraft(accountIdEnteredKey, false);
  // A launch that succeeds clears the drafts, and the account ID with them.
  const accountId = accountIdEntered ? typedAccountId : "";
  // It left the form once, so emptying the field is not enough to waive it.
  const [accountIdLeft, setAccountIdLeft] = useState(accountIdEntered);
  const mustWaive = accountIdEntered && accountIdLeft;

  const canMask = config?.mask_llm_prompts !== undefined;
  const tools = availableTools(config);
  const terms = parseMaskTerms(maskText);
  const regions = parseRegions(regionText);
  const lostTools = checkedTools.filter((id) => !tools?.some((tool) => tool.id === id));
  const accountIdMissing = accountIdEntered && !accountId.trim() && !launching;

  const cannotSend = config
    ? "This server does not support this limit."
    : "The server's settings are not loaded, so this limit cannot be sent.";
  const unsupported = `${cannotSend} Clear it to launch without it.`;
  const problems = {
    terms: terms.length > 0 && !canMask ? unsupported : maskTermsProblem(terms),
    accountId:
      (accountId.trim() || accountIdMissing) && !tools
        ? cannotSend
        : accountIdMissing
          ? "The account ID is not kept after a launch. Enter it again."
          : accountIdProblem(accountId),
    regions: regions.length > 0 && !tools ? unsupported : regionsProblem(regions),
    tools:
      lostTools.length === 0
        ? null
        : tools
          ? `No longer offered by this server: ${lostTools.join(", ")}. Untick to launch without.`
          : `${cannotSend} Untick the tools to launch without it.`,
  };

  return {
    accountIdEnteredKey,
    accountIdEntered,
    canMask,
    tools,
    maskText,
    setMaskText,
    regionText,
    setRegionText,
    checkedTools,
    lostTools,
    toggleTool: (id: string) =>
      setCheckedTools(
        checkedTools.includes(id)
          ? checkedTools.filter((t) => t !== id)
          : [...checkedTools, id]
      ),
    accountId,
    setAccountId: (value: string) => {
      setAccountId(value);
      setAccountIdLeft(mustWaive);
      setAccountIdEntered(value.trim() !== "" || mustWaive);
    },
    mustWaive,
    waiveAccountId: () => {
      setAccountId("");
      setAccountIdEntered(false);
    },
    /** The account ID has to be entered again, or cannot be sent at all. */
    canWaiveAccountId: accountIdMissing || (accountId.trim() !== "" && !tools),
    problems,
    blocked: Object.values(problems).some(Boolean),
    setCount: [terms.length, accountId.trim(), regions.length, checkedTools.length].filter(
      Boolean
    ).length,
    /** Request fields for the limits that were filled in, less the account ID. */
    body: {
      ...(terms.length ? { mask_terms: terms } : {}),
      ...(regions.length ? { aws_regions: regions } : {}),
      ...(checkedTools.length ? { selected_tools: checkedTools } : {}),
    },
    /** Takes the account ID out of the form, to submit it. */
    takeAccountId: () => {
      const id = accountId.trim();
      if (id) {
        setAccountId("");
        setAccountIdLeft(true);
        setAccountIdEntered(true);
      }
      return id;
    },
  };
}

export type ScopeLimits = ReturnType<typeof useScopeLimits>;
