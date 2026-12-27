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
 * drafts. The account ID is never a draft: it leaves the form when submitted,
 * and the draft `accountIdSentKey` only says that there was one, so that a
 * second try cannot go out without the account check by accident. */
export function useScopeLimits(
  draftKey: string,
  config: AppConfig | undefined,
  launching: boolean
) {
  const accountIdSentKey = `${draftKey}accountIdSent`;
  const [maskText, setMaskText] = useDraft(`${draftKey}maskTerms`, "");
  const [regionText, setRegionText] = useDraft(`${draftKey}regions`, "");
  const [checkedTools, setCheckedTools] = useDraft<string[]>(`${draftKey}tools`, []);
  const [accountId, setAccountId] = useState("");
  const [accountIdSent, setAccountIdSent] = useDraft(accountIdSentKey, false);

  const canMask = config?.mask_llm_prompts !== undefined;
  const tools = availableTools(config);
  const terms = canMask ? parseMaskTerms(maskText) : [];
  const regions = tools ? parseRegions(regionText) : [];
  const selectedTools = (tools ?? []).map((t) => t.id).filter((id) => checkedTools.includes(id));
  const accountIdMissing =
    tools !== null && accountIdSent && !accountId.trim() && !launching;
  const problems = {
    terms: maskTermsProblem(terms),
    accountId: tools ? accountIdProblem(accountId) : null,
    regions: regionsProblem(regions),
  };

  return {
    accountIdSentKey,
    accountIdSent,
    canMask,
    tools,
    maskText,
    setMaskText,
    regionText,
    setRegionText,
    selectedTools,
    toggleTool: (id: string) =>
      setCheckedTools(
        checkedTools.includes(id)
          ? checkedTools.filter((t) => t !== id)
          : [...checkedTools, id]
      ),
    accountId,
    setAccountId,
    accountIdMissing,
    launchWithoutAccountId: () => setAccountIdSent(false),
    problems,
    blocked: accountIdMissing || Object.values(problems).some(Boolean),
    setCount: [
      terms.length,
      tools && accountId.trim(),
      regions.length,
      selectedTools.length,
    ].filter(Boolean).length,
    /** Request fields for the limits that were filled in, less the account ID. */
    body: {
      ...(terms.length ? { mask_terms: terms } : {}),
      ...(regions.length ? { aws_regions: regions } : {}),
      ...(selectedTools.length ? { selected_tools: selectedTools } : {}),
    },
    /** Takes the account ID out of the form, to submit it. */
    takeAccountId: () => {
      const id = tools ? accountId.trim() : "";
      if (id) {
        setAccountId("");
        setAccountIdSent(true);
      }
      return id;
    },
  };
}

export type ScopeLimits = ReturnType<typeof useScopeLimits>;
