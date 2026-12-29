# Changelog

This file summarises what GRC Audit Swarm does at each tagged version. It is not a line-by-line commit log; the full history is in `git log`.

## Unreleased

**Self-review mode**
- Added explicit opt-in self-review mode chosen at audit creation (`self_review: true` with a required, bounded `self_review_reason`; a string up to 4,000 characters, at least one letter or digit, no invisible or control characters or Hangul fillers other than whitespace). Supplying a reason with self-review off is rejected (422). Two-person review remains the default, and legacy audits without the new fields load unchanged.
- The mode and reason are stored in the hash-chained `audit_created` trail entry; the first `audit_created` entry is authoritative (without falling back to mutable state fields), so neither can be toggled or overwritten after creation.
- In self-review mode, the preparer may approve Gates 1–3, override QA rejections, return work for rework, and record reviewer decisions (for both declared and per-reviewer-token identities); `normalise_identity` is used for same-person matching. Each such review action by the preparer is stamped `self_reviewed: "true"` in the trail and covered by the hash chain. `retry`, `audit_created`, and actions by other reviewers are not stamped.
- `report.md` and `oscal.json` show a factual IIA 15.1 disclosure stating that self-review mode was enabled and recording the creation reason (default wording pending owner sign-off, ADR-015), and `racm.xlsx` / `working-papers.xlsx` include `Self-review mode` and `Self-review reason` rows on their info sheets. Audits with self-review off omit them.
- The New Audit modal adds an unchecked-by-default self-review checkbox and conditional reason field with inline validation (omitting both fields when off); the session header, approval gate, report view, and audit trail pane display the mode badge, recorded reason, `Self-reviewed` markers, and IIA 15.1 disclosure when enabled.

**Tools and AWS regions per audit**
- `POST /api/sessions` and `/with-document` accept `selected_tools` (which of the 11 fieldwork tools the agents get; empty means all) and `aws_regions` (up to 20 regions; empty means the region of the environment). `GET /api/config` lists the tools in `available_tools`. An unknown tool or a malformed region is refused (422).
- Both are sealed in the hash-chained `audit_created` trail entry and shown in `report.md`, `oscal.json` and the spreadsheets. Audits created before this have neither, whatever their stored state says.
- CloudTrail, KMS, GuardDuty, IAM Access Analyzer and Security Hub are read once per region into one evidence record, with a section per region. If a region cannot be read, the record is partial and supports no "No exception". CloudTrail event selectors are still read in a trail's home region, which can be outside the chosen ones.
- A FAIL in any region refuses a "No exception", whatever is quoted. A region with no KMS key to test does not block one that quotes a region that passed.

**Plans that the evidence tools can test**
- Planning and its QA review get the descriptions of the evidence tools selected for the audit, with the AWS regions they read. The text is the description in each tool's code, which now also says what the tool does not cover and where its verdict uses a fixed criterion. No fieldwork model sees it: Fieldwork runs every selected tool without a model call.
- The planning prompt asks for one control for what the tools can show in full and another for documents, walkthroughs, approvals and reviews. Before, one control could mix both, so fieldwork had to conclude "Not tested" on a setting it had read. A requirement that no tool covers still gets a control.
- Expected results come from the standard stated in the scope, or from a framework chosen for the audit if the scope states none. If neither gives a criterion, the control stays and is planned to end as "Not tested".
- A control that the scope does not ask for needs a criterion from a chosen framework and has to concern the audit's theme. Anything else, and any criterion stricter than the scope, is named in a follow-up step that starts with "Suggestion, not in the scope:" and never decides a conclusion. The reviewer at Gate 1 can return the plan to make it a control. Before, a plan could hold controls from frameworks that were not chosen, and these ended as rated exceptions.
- The control for an area that the theme names also records the usual parts of that area that no other control covers. For access these are granting, changing, and removing access when a person leaves or changes role. A part without a criterion is planned to end as "Not tested", in a control apart from those that have one. Before, a plan could leave out the removal of leavers' access.
- When the planning QA review rejects a plan, it is told to give one fix per objection and to check that fix against its own rules. Before, it could offer two options and reject the chosen one in the next round.
- Where one setting makes another ineffective, such as a public grant that is blocked, the plan asks the working paper to name both. Where a tool's fixed verdict differs from the scope's standard, the values are compared with the scope.
- The planning QA review now also gets the scope text, with any uploaded document, and checks these rules. They are instructions to a model: no code check enforces them.

**Audit scope in the UI**
- The New Audit form has a field for the audit period and a collapsed section "Scope and data limits" for terms to mask, the AWS account ID, AWS regions and evidence tools. It names an invalid region before sending; the server's refusal does not say which one it was.
- The account ID leaves the form at launch and is kept nowhere in the browser. After a failed launch it has to be entered again, or the account check given up with a button. A limit that the server does not support blocks the launch until it is removed.
- The confirmation that the text has no unmasked client data is cleared when a launch succeeds, also in a form that was opened again meanwhile.
- A strip under the audit's title shows the period, regions, tools, number of masked terms, and the expected and observed account fingerprints. The trail pane shows each AWS account check with its result; only `matched` is shown as a match.
- An action refused because the trail does not verify (409) shows the server's message in full.
- Passes that a QA override accepted are described as passes the evidence check does not accept, no longer as passes without supporting evidence: some of their quotes are true but show a failing record.

**Removed unused code**
- Deleted the optional System-1 decision engine (`src/swarm/decision_engine.py`) and its `typesafe` extra, the unused sampling tables and seeded selection, the PoLL jury and cross-family selector helpers, the unused probe, line-indexed quote, surgical-retry, research-hint and state-machine alias helpers, and the unused frontend CSS and API wrappers. The AICPA minimum sample-size floor, model-family detection and disjoint-family check stay.

**AWS account binding**
- An audit can be bound to an AWS account at creation, with `expected_account_id` or `expected_account_fingerprint`. Only a fingerprint is kept, sealed in the `audit_created` trail entry; the account ID is never stored, logged, returned or exported. Before Fieldwork reads evidence or calls a model, the account of the AWS credentials is compared with it, and another account or a failed check stops the phase in `ERROR_PHASE_2`. Demo mode does not check.
- Each check adds an `aws_account_checked` entry to the trail with its result and `identity_source: "system"`. The observed fingerprint in the API, `report.md`, `oscal.json` and the spreadsheets comes from the newest entry. An audit without an expected account records the one it saw.
- For a bound audit, the account of every finding in the Prowler file (`PROWLER_FINDINGS_PATH`) is compared too. A finding from another account stops the phase. A file that does not name the account of every record is recorded as `credentials_only`, not as `matched`. Security Hub findings are not compared; their evidence record states how many accounts they name.
- Every action that adds a trail entry first verifies the trail against its anchor, and Fieldwork does so before its crew runs. A trail that is `broken`, `truncated` or `anchor_mismatch` gets a 409 that says what to do, and nothing is changed. Before, an approval made with a wrong `VAULT_ENCRYPTION_KEY` left the audit broken after the key was put back. This applies to every audit, bound or not.
- Validation errors (422) return `loc`, `msg` and `type` only, without the submitted values.

**Statements in evidence and reports**
- The first line of a Security Hub evidence record states how each filter compares, such as `WorkflowStatus NOT_EQUALS 'SUPPRESSED'`. It showed only the value, so a report could say that the import held suppressed findings only. Records stored before this version keep the old line.
- When the audit period field is empty, Planning and Reporting are told to treat an audit period typed in the theme or business context as the auditor's own, to describe one found only in an uploaded document as stated in that document, and to describe any other as assumed. `report.md` says after "Not recorded" to confirm any audit period stated in the report text, because it may come from the scope text or be assumed by Planning. Before, a report could state the period that Planning had assumed as if the auditor had recorded it.

**Client evidence and models**
- Evidence from a real AWS account or a scanner file goes to a model only with `ALLOW_CLIENT_EVIDENCE_TO_LLM=1`. Without it, Fieldwork stops in `ERROR_PHASE_2` before AWS or the file is read, and Reporting on such evidence stops too. The gateway checks again before every request. This applies to local models as well.
- Demo mode, the AWS emulator and the evaluation harness need no setting. AWS counts as simulated only if every service uses one local endpoint that reports the account ID of moto or LocalStack.
- An audit whose fieldwork started before this version has no recorded evidence source, so Reporting and a rerun of Fieldwork need the setting, also when the emulator was used. Audits recorded as demo runs do not.
- The evaluation harness ignores configured AWS endpoints (`AWS_ENDPOINT_URL`, `AWS_ENDPOINT_URL_<SERVICE>`, `endpoint_url` in a config file). Before, its calls went to such an endpoint instead of the simulated account.
- The generation record and the approval trail hold the evidence source and whether the setting was on, and the trail also names the QA model.

**Evidence records**
- `GET /api/sessions/{id}/evidence/{vault_id}` returns one evidence record of an audit: its text as stored, source, operation, region, collection time, caller, collection status, the lines that rest on a failed read, the digest and whether it verifies now, and the findings that cite it with the lines of their quotes. An unknown ID, a malformed ID and a record of another audit get the same 404. A record that does not verify is returned without its text, with the reason.
- `GET /api/sessions/{id}/export/evidence.zip` holds every record that a finding cites: `evidence.md` with the fields above and how to recompute the digests, and one text file per record. Records that are missing or do not verify are listed. It follows the same trail checks as the other exports. `report.md` and `oscal.json` point to it.
- "Open evidence record" on a finding card and in the Vault pane, and an icon in the weak-evidence summary at Gate 3, show the record with the quote highlighted and the lines that rest on a failed read labelled. The Vault pane is now also there at Gate 3 and after completion.
- A stored record with a field of the wrong type no longer makes the quote check fail with a 500. It does not verify.

**Choice of the drafting provider**
- `LLM_PROVIDER` names the provider that drafts. With more than one provider configured and no `LLM_PROVIDER`, a phase or an evaluation stops with an error that lists them. Before, `OLLAMA_MODEL`, `NVIDIA_API_KEY` or `OPENROUTER_API_KEY` silently replaced Gemini. A setup with one provider works as before.

**Consistent conclusions at Gate 3**
- Gate 3 refuses the engagement conclusion "Satisfactory" while the classification of record of any deficiency is Material Weakness or, on the risk rating scale, High. The refusal names the deficiency. It checks the decisions in force at approval, so a classification raised after the conclusion was recorded counts too. No other combination is restricted.
- The engagement conclusion form no longer preselects "Satisfactory". Nothing is selected, and saving needs a choice.
- A control with an effective design whose operation was not tested is shown as "No exception (design only; operation not tested)", and one with effective operation whose design was not tested as "No exception (operation only; design not tested)", in the sign-off table of `report.md`, the spreadsheets, the OSCAL finding title and the findings board. The stored result and the OSCAL `result` prop stay "No exception".
- Gate 3 needs a scope limitation for a key control tested for design or operation only, as for one not tested at all. An Exception still needs none: it is reported as a deficiency. Audits already completed verify and export as before.

**Rules for the Executive Summary**
- The prompt of the summary writer now has rules for the points on which summaries were rejected: mention every deficiency with its proposed classification, state only what was read, keep the exact term for what was tested, and use SOX terms only where the report does. In rehearsals, summaries were rejected for claims wider than the evidence, such as "no lasting record" for a CloudTrail read that returned no trail.
- It is also told to say briefly when the report says that a proposed classification depends on something that was not evidenced. The QA review is told to reject a summary that leaves this out.

**Reasons for a SOX classification**
- For SOX / ICFR scopes, the deficiency evaluation is told to state what decides between Control Deficiency and Significant Deficiency: the financial data or dependent controls that the gap can affect, whether that was evidenced, and the tested control, if any, that mitigates it. If a deciding fact was not evidenced, it names the fact and the classification that each answer would give, and still proposes one. No rating criteria were added, and the text for other scopes is the same.

**Report QA review**
- When the QA review rejects a report, it is told to give one fix per objection and to check that fix against its own rules. Before, it could reject in the second round a sentence that it had suggested in the first.
- It is also told to reject a report that leaves out a limitation stated in the deficiency evaluation, and an Executive Summary that leaves out one on which a proposed classification depends. It does not see the working papers or the rejected draft, so it cannot notice a limitation that the evaluation itself no longer states. These are instructions to a model: no code check enforces them.

**Collection time and account check in the Fieldwork prompts**
- The drafting model and the QA model now see when each evidence record was collected (UTC) and, in fixed words, how the AWS account check ended: matched, not compared because no expected account was set, not checked, or mismatch. For Prowler and Security Hub findings the time is that of the import, not of the scan. Before, QA could reject a correct reading because the account ID was hidden and the output had no timestamp. Code writes both outside the stored evidence, so a quote of them does not verify and stored records do not change. Account IDs and fingerprints stay out of these lines.

**Partial evidence**
- A "No exception" is refused when any read behind the AWS record it cites failed. Before, a finding could pass on `"Bucket": "acme-payroll-2026"` when every other S3 read was denied. Correct passes are refused too, such as "a compliant trail exists" when another trail could not be read: collect again with the permission, conclude "Not tested", or override. Exceptions are not affected.
- It is also refused when its quote shows no tested value (only a name, an ARN, an ID, a region or a tool's fixed note), or contains a verdict other than PASS or NOT_PUBLIC.
- It is also refused, whatever is quoted, when the overall verdict of the AWS record is FAIL or UNKNOWN. Before, `"KeyRotationEnabled": false` from a failing KMS record passed. A root account summary that fails still supports a pass on the value that is right (root MFA or no root access keys).
- It is also refused when the quote shows a value that fails in a record without an overall verdict, or with one that passes: a user without MFA, a public bucket, bucket policy or ACL grant, the reasons why a bucket is public, a trail that is not logging, not validated or logs only part of the management events, a GuardDuty detector or Access Analyzer that is not active. If any user has no MFA or any bucket is public, the result of one that passes has to be quoted with its name. A control with a numeric limit, such as "at least 95% of users have MFA", is passed only by a supervisor: the crew quotes the totals, the check refuses them, and the override records the decision. Before, `"without_mfa": 2` or another bucket's `"Verdict": "NOT_PUBLIC"` passed.
- When AWS leaves root MFA or the number of root access keys out of the account summary, the record says unknown and its verdict is UNKNOWN. Before, it said 0, so "no root access keys" passed on a value that was never read. The value AWS did return can still be quoted.
- For every "No exception", code counts what fails in the whole cited record, whatever the finding quotes, and states it without names: "the cited record also shows 1 user without MFA". It is on the findings board, in `working-papers.xlsx` (new column "Failures in the Cited Record"), `report.md` and `oscal.json`, and `POST /api/evidence/verify` returns `failing_members` or `failures_not_counted` if the request names the audit. It covers the root account and the AWS records with several users, buckets, keys, trails, detectors or analyzers; "at least" marks a record that is not complete. For a scan, the board and the exports say what else did not pass in the check that is quoted: "the check quoted here also has 3 findings with the status FAIL in this scan" (`quoted_check_failures`). If only other checks have such findings, the exports give one number over all checks. If the record was deleted, cannot be read, or shows no failure but does not say that it is complete, the board and the exports say that the failures were not counted. Nothing stored changes, so it applies to older audits too.
- The QA agent is told to compare settings such as the minimum password length with what the control expects, because no code check does.
- From Prowler and Security Hub findings, a "No exception" has to quote at least one finding with the status PASS or PASSED and no finding or total (of a check, of the `Summary:` line, or of the checks a long import does not list) with another status. Before, a `[FAILED]` line, the totals or the title passed. Scanner records stored earlier are checked too.
- Both rules apply to audits that already exist: one waiting at Gate 2 can be refused there, and `report.md` of a completed one lists such a pass under "Passes the Evidence Check Does Not Accept".
- The crew gets one retry with the reason. After that the fieldwork is QA-rejected. A supervisor's override records these controls in their own trail field, `unsupported_passes`, and does not waive the check that the quote verifies.
- Gate 2 applies the same check to the conclusion of record, so a pass that a reviewer withdrew does not block. Audits already waiting at Gate 2 with such a pass are refused there until the fieldwork is returned for rework or a reviewer's challenge withdraws the pass.
- AWS evidence records now also say when their collection was complete. Records without a collection status (older AWS records, demo data) are treated as before.
- Partial and failed collection is shown on the findings board, in the weak-evidence summary at Gate 3, in `working-papers.xlsx` (new column "Evidence Collection"), `report.md` and `oscal.json`. `report.md` lists passes that the evidence check does not accept in their own section. `POST /api/evidence/verify` returns `collection_status` and `pass_objection` when there is one.

**What Gate 1 shows about a plan**
- Above the approval button, Gate 1 now names the risks that have no control, from the risk list the plan was drafted from, and lists the suggestions with the control that holds them. Code compares the risk IDs; no model is asked. Before, a risk could be left out without a word, and suggestions were only in the third tab of a closed control card.
- For information only: it blocks no approval and is not part of what an approval seals. For plans made before this, the risk list was not stored and Gate 1 says so.

**Tolerance in the RACM**
- A control can have a tolerance: the percentage or number of all IAM users that may be without MFA, or of all S3 buckets that may be public, with the quote that allows it. Code removes one whose quote is not in the scope, the uploaded document or a reviewer's Gate 1 rework note, and the text at Gate 1 says so. It is shown in the plan and in `racm.xlsx` (new columns "Tolerance" and "Tolerance Basis"). If the cited record has failures, code writes the real numbers and whether they are above the limit into a "No exception" (`counted_failures`), never the model, and Gate 2 counts again. Such a pass is always refused, within the limit or above it and whatever it quotes, until a supervisor's override names the control. Code does not change the conclusion. The findings board, `working-papers.xlsx` (column "Failures and Tolerance", only if there are such failures), `report.md` and `oscal.json` show the numbers with the limit, also after the override. The planning prompt does not offer a tolerance yet. Approvals of existing audits stay valid.
- A "No exception" that cites a complete record of a kind that code does not count, such as "no password policy is set", now says that instead of "cannot be read".

**The automatic retry keeps its previous draft**
- After a QA rejection in Planning or Reporting, the automatic retry now sees the draft that was rejected and is told to change only what the rejection names and what must change with it. Before, it wrote everything again, and most objections in second reviews were about newly written text. An error that the first review missed now stays in the text (see docs/LIMITATIONS.md).
- In Reporting the deficiency evaluation is shown its previous version too. Before, the retry wrote it again without it, and in a rehearsal two limitations that it had stated were lost.
- Fieldwork, a retry or rework started by a person, and drafting with Ollama or Groq work as before.

**Evaluation answer key v1.2.0**
- One keyword was added to v1.1.0: a control such as "Access to the billing system is reviewed quarterly" is matched to the access review area. Scenarios and expected outcomes are the same. The owner signed it off on 2026-12-27 (`answer_key.v1.2.signoff.md`) and it is now the default. v1.1.0 and v1.0.0 can still be selected with `--answer-key`.
- A wrong pass on a control that names both a setting and a review of the access to it can now show as a possible false pass, checked by hand, instead of a false pass.

**Evaluation answer key v1.1.0**
- `evals/scenarios/answer_key.v1.1.yaml` covers the six AWS reads that v1.0.0 predates: a disabled root MFA and a missing CloudTrail trail are exceptions, while log review stays Not tested. The owner signed it off on 2026-12-25 (`answer_key.v1.1.signoff.md`) and it was the default until v1.2.0. v1.0.0 is unchanged and can still be selected with `--answer-key`.
- In s01 the key accepts Material Weakness when one evaluation covers both the password policy and user MFA, and the report lists it for a check by hand. For either one alone it is still wrong.
- The harness runs all nine AWS reads, and an AWS tool added without an answer-key update fails a test.

**Back to fieldwork from Gate 3**
- At Gate 3, `POST /api/sessions/{id}/return` with `phase: 2`, `gate: 3` and review notes sends the audit back to fieldwork. The report draft is dropped (the trail keeps its digest) and Gate 2 must be approved again. Decisions on papers or a report that changed, management responses included, have to be entered again.
- `gate` is the gate the return is made at and defaults to the phase. A Gate 2 return that arrives after Gate 2 was approved is still refused (409).
- The Gate 3 form asks whether the report or the fieldwork needs rework, and lists what has to be done again before the audit is sent back. The trail pane shows the return and that the earlier Gate 2 approval no longer counts.
- Trail verification accepts the replaced working papers only with the matching return entry. It now checks every approval that was not cancelled, not only the latest one.
- Only the approver of the new working papers is kept from approving Gate 3. `report.md` and `oscal.json` show the return and mark or leave out the cancelled approver.
- Incomplete working papers found at Gate 3 can be sent back to fieldwork; before, they needed a new audit.
- Gate 2 needs an approval of Gate 1 in the trail, and Gate 3 approvals of Gates 1 and 2, that are not cancelled and match the current artifact. An audit whose saved status had been edited could pass Gate 3 without them, and its trail verified as `ok`. Verification now reports a report without them as `approval_missing`, and such an audit is not exported.
- `report.md` prints the review notes of every return.

**Completed audits need the Gate 3 approval**
- Trail verification reports an audit whose stored status is `COMPLETED` as `approval_missing`, and refuses its exports, unless the trail holds approvals of all three gates that match the current artifacts. Editing the status to `COMPLETED` used to verify as `ok`.
- Versions before 2026-09-17 completed an audit without recording Gate 3, and a QA override in the old Streamlit UI could do so until 2026-09-25. Those audits stay `legacy_unchained` and still export; the verification detail says that no Gate 3 approval is recorded.
- The rule also holds for a trail that the signing key cannot verify (`unkeyed`, `key_unavailable`), which used to export. An audit approved before the key was set still exports.
- `unkeyed` and `key_unavailable` are reported only after every check that needs no key. One appended entry used to hide an edited conclusion or a cut trail, which then exported.
- A conclusion or classification changed after the Gate 3 approval, by setting the status back in the sessions file, is reported as `approval_missing`.
- An approval that cannot be recorded leaves the audit at its gate.
- Exports state "Approved at Gate n" only for an approval in the trail, otherwise "No approval in force at Gate n". Before, the text followed the status alone. The same goes for the OSCAL report approver and for the plan and working papers in the UI.
- Exports verify stored artifacts that this version cannot read as they are stored, so such an audit is no longer refused as changed. If the plan is the part that cannot be read, every export returns 409 with that reason, because controls without a working paper could not be listed.

**Fieldwork at Gate 3**
- At Gate 3 and after completion the UI switches between Report, Fieldwork and Plan. Findings, evidence quotes, saved decisions and the RACM are readable there; Gate 3 is still approved on the report. Unsaved text in the report's forms is kept.
- A summary above the report lists quotes that do not verify in the vault now, a QA override of the fieldwork and controls without a working paper, with links to the findings. It says so when the working papers, the plan or an old override could not be checked.
- A damaged stored plan or working papers no longer crashes the weak-evidence summary or the findings board.
- `report.md` has a section "Evidence Quotes Not Verified or Accepted by Override", with one line per control, or a line saying the working papers could not be read. It is left out when there is nothing to list.

**Current models**
- The default Gemini model is `gemini-3.8-flash`; `gemini-2.5-flash` was shut down on 2026-12-01.
- Claude and OpenAI reasoning models are called without a `temperature`. Call receipts and generation records hold no temperature when none was sent, including in demo runs.
- Anthropic requests allow 20000 tokens, thinking included, and the Gemini drafter and a separate QA model have 600 seconds to answer. A refusal stops the phase with a clear error.
- A read timeout names the model and the limit, and an HTTP error shows the provider's own message without the API key or any URL.
- Spaces and newlines around an API key are ignored. A key with other characters that a header cannot hold is refused without showing it, and any run of 8 or more key characters in a provider's message is redacted, also when encoded.
- The path, query and login of a base URL can hold a secret, so they are redacted in a provider's message, and a base URL that cannot be read is not quoted. `httpx` no longer logs the full URL of each request.
- `evals/run.py` refuses an `--env-file` that does not exist, instead of ignoring it.

**Error and log redaction**
- Stored errors, QA rejection reasons, human dossiers, retry/override trail entries, phase error logs, and SSE/job error messages now share `redact_error_text` (`src/swarm/evidence.py`), replacing account IDs, AWS access key IDs (`AKIA`/`ASIA`/`ABIA`/`ACCA`), labelled AWS secret access keys and session tokens (`aws_secret_access_key`, `secret_access_key`, `SecretAccessKey`, `aws_session_token`, `session_token`, `SessionToken`), provider API keys (`sk-`, `gsk_`, `nvapi-`, `AIza`, `Bearer`), URL userinfo credentials, and sensitive query parameters (`api_key`, `apikey`, `x-api-key`, `x_api_key`, `access_token`, `auth_token`, `session_token`, `refresh_token`, `token`, `client_secret`, `secret`, `private_key`, `key`, `x-amz-security-token`, `x-amz-signature`, `x-amz-credential`, `sig`, `password`) with `[REDACTED]`.

**Recovery**
- An audit whose phase was running when the API stopped moves to `ERROR_PHASE_n` at the next start, with the reason, and can be retried. So does one whose phase job fails outside the crew, or whose result cannot be saved.
- Review notes from a return for rework stay in the prompt through every retry of that round, together with the latest QA rejection reason. Before, a crew error or a second QA rejection dropped them.
- A human action that cannot be saved returns 503 and changes nothing, so the same request works later. One that fails before that, for example while the approval is being recorded, changes nothing either.
- An action on an audit with a stored part that cannot be read returns 409, and the stored data is kept. Before, the action overwrote it.
- An API process that was stopped but is still finishing a phase can no longer overwrite approvals recorded by the process that replaced it: a save whose approval trail lacks stored entries is refused.
- A trail anchor file that cannot be read stops actions, exports and new audits with a 503 that names the file, and nothing is changed. The trail is shown as `anchor_unreadable`, and the trail pane says when an intact trail has no anchor. Before, a file without read permission gave a bare 500, and a damaged one counted as no anchor: approvals were accepted, the trail was shown as intact, and a file holding `[]` was overwritten.
- An approval that is saved but whose trail anchor is not stands, and an export waits for an action that is being saved.
- The status of a phase that ends changes after its reason and summary are in place, so an action at that moment cannot lose the QA rejection reason.
- One malformed stored session no longer breaks the audit list. It is left out of the list and logged.

**Review findings**
- Segregation-of-duties name comparisons (and duplicate checks in the reviewer-tokens registry) now ignore zero-width/invisible format and control characters, invisible fillers and variation selectors, Latin/Greek/Cyrillic combining diacritics, compatibility forms, Latin lookalike letters from Cyrillic/Greek (including Greek lunate sigma), and punctuation such as trailing dots; names that hold no letter or digit after normalisation are refused. Non-decomposing distinct Cyrillic letters (`ү`/`у`, `һ`/`н`) and kana/Arabic/Hebrew/Indic distinguishing marks are preserved, while NFKD-decomposing Cyrillic letters with combining diacritics (`й`/`и`, `ї`/`і`, `ў`/`у`, `ё`/`е`, `ѓ`/`г`, `ќ`/`к`) fold with their base letter.
- The audit trail pane says "Different model family" where it said "Cross-Family PoLL": no jury runs.
- Half of a surrogate pair in a new audit's text, or in its uploaded scope document, is replaced with U+FFFD. One already stored in an audit's name, theme, context, frameworks or preparer no longer makes the audit list or that audit fail with a 500. One inside a stored plan, working papers or report still does.
- A scope limitation form left open closes when the audit leaves Gate 3.
- `ENFORCE_DISJOINT_QA_FAMILY=1` stops the phase when `QA_LLM_MODEL` is not set, instead of letting QA run on the drafting model.
- The model family is read from the model's name, not from the server that runs it: `ollama/qwen3` was recorded as `meta`, and `openai/qwen3` as `openai`. Gemma, Phi and Grok are recognised. The same model under another provider or tag is refused as its own reviewer when families are enforced.
- With `AUDIT_ENFORCE_CROSS_FAMILY=1`, a refused model pair ends the phase in `ERROR_PHASE_n`. The audit used to stay in `RUNNING_PHASE_n`.
- Corrected statements in the architecture, case study, security and decision documents that no longer matched the code.
- Feedback from QA or a reviewer now tells the drafting tasks not to mention the feedback or earlier drafts. In Reporting, where several tasks get it, each is also told to apply only the items about its own document. An Executive Summary had ended with a note listing the rework items.

**Evaluation**
- The evaluation never reads the user's AWS config and credentials files. Before, it stopped with an error when `AWS_DEFAULT_PROFILE` named a profile that does not exist. It also ignores `AWS_USE_DUALSTACK_ENDPOINT` and `AWS_USE_FIPS_ENDPOINT`, which sent its calls to real AWS host names.
- `evals/run.py` says INCOMPLETE and exits with code 3 when a run does not finish. It used to exit with 0 and print only the false-pass rate.
- The console and the report show, beside the false passes, the control areas that should fail but are missing or wrongly "Not tested", and the rejections the harness overrode. The Markdown report holds every error text and rejection reason, and the console shows why a run stopped as soon as it ends.
- The evaluation stops when the provider refuses a request (HTTP 401, 402 or 403, or that error code in an HTTP 200 reply), as for a bad key or no credit, and names the scenarios it did not run.
- A crash is no longer counted as a QA rejection, also in the QA catch rate, and a rejection by a code check is told apart from one by the QA model.
- A control that covers more than one area is listed for a check by hand and not scored, unless the key expects all of them to fail or all of them to pass. It was scored under one area without a word, which could hide a false pass. A pass on it is a possible false pass in the headline. A control matched to an area only by the evidence it cites is listed too.
- The control description decides the area, and a weaker mention of an area with another expected result is not dropped. Test steps count only when the description matches none.
- `Not tested` on the review or approval of a setting is checked by hand. It counted as wrong because a tool reads the setting.
- The headline counts passes without supporting evidence, such as change management passed on a quote from the password policy, and the findings that match no scored area with how many of them were passed.
- A phase that stops with an error ends its run, which is reported as incomplete with the reason. What the crew had finished before the error is kept in `run.json`.
- Each evaluation run writes `racm.xlsx`, `working-papers.xlsx`, `report.md` and a one-page `scoring-sheet.xlsx` for scoring by hand. Files and the summary are written as soon as a run ends, so Ctrl-C keeps the finished runs. A failed write leaves the last good file and is reported in the headline.
- `run.json` keeps the git commit, generation records, every crew attempt's outputs (rejected drafts included), linter results and call receipts. Receipts hold the model name the provider returned and say when token counts are estimates.
- `evals/run.py` prints the models, their families and the host of a custom base URL before the first call, and refuses to start when `PROWLER_FINDINGS_PATH` is set. Token use is shown per model, and estimates are labelled.
- Output tokens include thinking that a provider counts only in its total.
- The fieldwork prompt and the evidence rejection now say that a quote needs at least 15 characters.
- The `report.md` of an evaluation run lists the evidence quotes that do not verify or were accepted by override, as the app's export does.
- The headline counts possible false fails: an exception on a control to check by hand when the key expects none of its areas to fail. It also counts exceptions on findings that match no scored area. Before, only the passes were counted.
- The `report.md` of a completed evaluation run no longer says "No approval in force at Gate 3". It shows the approvals in force, and its title says that the harness approved the gates, not a person.
- The evidence tools read the simulated account as a read-only auditor role instead of moto's default `user/moto`, which made the model question the source of the evidence.
- The evaluation report says "Scores are against a draft answer key" only when the key's status is not `REVIEWED`.

**QA reviewer model**
- A `QA_LLM_MODEL` without a known provider prefix is refused. `claude-...` without `anthropic/` was taken for an OpenAI model, so its API key was sent to api.openai.com.

**Gate completeness**
- A gate is refused (409), with or without `AUDIT_STRICT_LINTER`, for a RACM without controls, a control without a finding or a finding outside the RACM, a duplicate control ID, a blank, padded or duplicate deficiency ID, a deficiency that names an unknown finding, and an Exception or preliminary deficiency that no deficiency covers. A crew's output that fails the check is retried once, then moves to `QA_REJECTED_PHASE_n`. A failure in the approved plan needs a new audit; one in approved working papers needs a return to fieldwork.
- Up to Gate 1, control IDs that are blank, padded or contain a comma are refused, and so are IDs that differ only in case or surrounding spaces.
- Of these failures, a QA override can accept only a control without a finding. It counts as "Not tested", needs a scope limitation before Gate 3 and is marked in the exports.
- The final report is assembled in code instead of by a model call after QA. The tone QA runs last and reviews every part, and `compliance_tone_approved` is its verdict.
- `linter_passed` is `null`, not `true`, when the linter did not run.

**Evidence verdicts**
- A failed AWS read is still recorded in the vault, but no quote of it verifies. When part of a result was not read, only the values that were read can be quoted.
- Quotes from Prowler and Security Hub records must be whole lines. Records stored before this change still match by substring.
- The CloudTrail check passes only if the trail logs all management events, and sees multi-region trails homed in other regions. It needs `cloudtrail:GetEventSelectors`; without it an otherwise compliant trail is UNKNOWN.
- The KMS, GuardDuty and IAM Access Analyzer results name the one region they read. A region with no enabled customer-managed symmetric KMS key is UNKNOWN, not a pass.

**Review work in the UI**
- Unsaved review text and the reviewer's name survive switching audits, and a failed action is reported even after switching. Text written about an artifact is dropped once that artifact is re-run.
- Saved decisions can be read back. If a newer decision was recorded while a form was open, replacing it has to be confirmed.
- A control without a working paper has its own card, with the usual decision controls.
- An audit or audit list that cannot be loaded or updated says so and offers a retry.
- The New Audit dialog can be closed while a launch is pending. A launch that then fails is reported, and the form stays filled in.

**LLM calls**
- A call is tried up to three times when the connection fails or the provider answers HTTP 408, 429, 500, 502, 503, 504 or 529. Read timeouts are not retried.
- A reply cut off at a token limit, or an error inside an HTTP 200 reply, stops the phase with an error that says so.
- OpenRouter requests are sent with `max_tokens` 8192, because it otherwise reserves the full context window and can refuse a low balance with HTTP 402.

## v0.2.0 — 2026-11-21

**Zero-Framework Runtime, Direct `httpx` Gateway & IIA GIAS 15.2 Remediation Follow-Up (ADR-013)**
- Replaced `crewai` and `litellm` with a zero-framework runtime (`src/swarm/crews/_compat.py`) and direct `httpx` structured LLM gateway (`src/swarm/llm_gateway.py`) that emits cryptographic `LLMCallReceipt` hashes (`prompt_sha256`, `response_sha256`, latency, token usage).
- Added 13 deterministic Python audit-methodology linters in `src/swarm/linters.py` (`D1`–`D4`, `D6`–`D14`; rule `D5`, the Gate 2 to Phase 3 effective-view handoff, is enforced in `src/swarm/audit_flow.py`), 5 Distortion Traps (`TRAP-1`–`TRAP-5`), an anti-slop lexicon linter, fail-closed strict linter enforcement (`AUDIT_STRICT_LINTER=1`), and surgical single-control retry (`merge_surgical_finding_retries`).
- Added optional library primitives for System-1 `Jev`/`Kev` single-token logprob scoring (`src/swarm/decision_engine.py`), disjoint-family QA routing and Panel of LLM Evaluators (`PoLL`) jury helpers (`src/swarm/model_routing.py`), and seeded HMAC-SHA256 audit sampling with AICPA sample tables (`src/swarm/sampling.py`), with provenance surfaced in `GenerationRun` and the UI (`AuditTrailPane.tsx`).
- Expanded live read-only AWS evidence collection to 9 collectors (IAM password policy, IAM user MFA, IAM root account summary, IAM access key age/rotation, S3 Block Public Access, CloudTrail multi-region trails, KMS CMK rotation, GuardDuty detectors, and IAM Access Analyzer) in both `aws_tools.py` and `mcp_server.py`, and added local Moto AWS emulator support (`docker-compose.emulator.yml`, `scripts/seed_aws_emulator.py`).
- Standalone MCP server (`src/swarm/mcp_server.py`) now exposes all 9 AWS collectors and redacts AWS account IDs on both success and error outputs.
- Structural deepening: extracted `prompt_inputs.py`, `provenance.py`, and `trail.py` from `audit_flow.py`, and refactored `oscal_ar.py` while populating OSCAL 1.2.1 `assessment-results.local-definitions.objectives-and-methods`, adding `evaluate_oscal_drift()`, and adding the `"RACM Crosswalk"` worksheet to `working-papers.xlsx` (`src/api/exports.py`).
- Added `skills/iso_27001.yaml` (ISO/IEC 27001:2022) and `skills/soc2_tsc.yaml` (AICPA SOC 2 2017/2022 TSC), and updated `skills/aws_cloud_security.yaml` and `skills/pci_dss.yaml` (PCI-DSS v4.0.1).
- Added post-issuance `remediation_verification` reviewer decisions per IIA GIAS Standard 15.2 across the backend, exports, and React UI (`DeficiencyDecisions.tsx`), alongside frontend polish.

**Evaluation answer key**
- The LLM-layer answer key (`evals/scenarios/answer_key.v1.yaml`, v1.0.0) is reviewed and signed off by the owner; evaluation reports no longer open with the "not yet reviewed" banner.

**Reviewer decisions (ADR-011)**
- At Gates 2 and 3 a reviewer records decisions beside the AI draft: sign-off or challenge per finding, a scope limitation for untested controls, a classification, five-part write-up and management response per deficiency, and an engagement conclusion. Gates 2 and 3 refuse approval until the required decisions exist, and list what is missing.
- Each decision is appended to the approval trail; Gate 2 and 3 approvals also record a digest of that phase's decisions, so a decision edited, removed or added afterwards is reported by trail verification.
- Exports (report, working papers, OSCAL) show the reviewer's conclusion of record, with the AI draft beside it where they differ.
- The UI has decision controls on the findings board and the report view, and a checklist of missing decisions at each gate.

**Per-reviewer tokens (ADR-012)**
- Optional `REVIEWER_TOKENS_FILE`: when set, creating an audit, gate actions and decisions need a personal `X-Reviewer-Token`, the token's owner is recorded as the person acting, and trail entries record `identity_source` (declared or authenticated). Only hashes are stored; a CLI issues tokens. Not SSO and no MFA — see docs/SECURITY-AND-DATA.md.

**Evidence imports**
- Read-only import of Prowler JSON (OCSF and legacy) and AWS Security Hub (ASFF) findings as vault evidence, labelled as point-in-time results rather than operating effectiveness (docs/INTEGRATIONS.md).

**Fixes**
- Scanner imports: fields are collapsed to one line (newlines, Unicode line separators and control characters removed; titles/ids capped), so a crafted finding title can no longer forge a separate `[PASS]` line in the evidence text; output given to agents is wrapped as untrusted scanner data.
- Scanner imports: failing and higher-severity checks are listed first and every check keeps its header line with counts, so the 300-line detail cap cannot hide a critical FAIL.
- API: state-changing requests from another site's page are refused (403 `origin_not_allowed`, including fail-closed handling in `src/api/origin_check.py`), closing a cross-site request path through the Compose nginx proxy, which adds the API token to every request.
- AWS tools: fixed IAM access-key age pagination and error handling in `collect_access_key_age`.
- API: the Prowler upload requires `uploaded_by` (or a reviewer token) and records it in the vault record; deleting a draft requires `deleted_by` (or a reviewer token) and logs it.
- Compose nginx: the Prowler import route accepts up to 11 MB, matching the API's 10 MB file limit (6 MB elsewhere).
- Trail anchor: a trail cut back and extended again no longer moves the anchor; the save is refused and verification reports `anchor_mismatch`. Exports verify the trail and return 409 for a trail that shows a change, and state the verification status in the report and OSCAL. Vault records are bound to their audit session, and the Gate 2 quote check refuses another session's record. Vault records are written atomically.

**Reliability and interoperability**
- New LLM provider: OpenRouter (`OPENROUTER_API_KEY`, optional `OPENROUTER_MODEL`, default `meta-llama/llama-3.1-8b-instruct`), selected after NVIDIA NIM and before Gemini (docs/CONFIGURATION.md).
- Evidence quotes shorter than 15 characters no longer verify: a short fragment could match almost any record. In the offline replay this lowers citation faithfulness from 7/8 to 5/8, because two canned quotes in scenario s01 were too short to identify their evidence.
- AWS tools report boto3 errors to the agent instead of swallowing them.
- OSCAL export: RACM control IDs shaped like NIST SP 800-53 IDs (for example `AC-2`) link to the NIST control catalog.
- `app_version` falls back to `pyproject.toml` when the package is not installed, so provenance records carry a version in source checkouts instead of `unknown`.
- Crews receive the audit's `session_id` explicitly, so the evidence each run registers is bound to that audit.

**Evaluation**
- Two answer-key setups that scored correct answers as wrong were fixed, and the key now rejects unknown fields.
- The harness's automated reviewer records the decisions each gate now requires; offline replay metrics are unchanged.

**Docs and demo**
- The demo's `after_issue` management response no longer claims to have been received after it was transcribed; `review_decisions.py` now rejects a `received_on` later than the date the decision is recorded (422).
- The exported report now opens with a short "Conclusions of Record" block (engagement conclusion, each deficiency's classification of record, scope limitations) when reviewer decisions exist, and labels the executive summary below it as the AI-drafted summary.
- DECISIONS.md: removed the stale note that the UI does not record decisions (it now does — `frontend/src/components/audit/decisions/`); ADR-011 gained an owner-confirmation table for its provisional defaults and an explicit open question on management responses recorded after issuance.
- ADR-011: the owner confirmed all fifteen reviewer-decision policy defaults as proposed, including management responses staying recordable after issuance; the ADR, `review_policy.py` and ARCHITECTURE.md no longer call them provisional.
- CASE_STUDY.md now covers reviewer decisions (ADR-011) and per-reviewer tokens (ADR-012), and no longer describes reviewer identity as only a typed name.
- CI: the coverage gate is 90% (was 50%; actual coverage is ~94%), and the pyright job also checks `evals/`.
- Regenerated `docs/sample-run/` so its report shows the new block and consistent demo dates.

## v0.1.0 — 2026-09-27

First tagged version. Summary of what the project does at this point:

**Audit workflow and review mechanics**
- Three-phase flow (Planning, Fieldwork, Reporting) run as CrewAI crews, each ending with an automatic QA reviewer and a human gate (`src/swarm/audit_flow.py`, `src/swarm/state/machine.py`).
- QA reviewers run at temperature 0 and fail closed: a rejected or unparsable output triggers one automatic retry with the rejection reason, and a second rejection stops the phase in `QA_REJECTED_PHASE_n`.
- At each gate a reviewer can approve, return the phase for rework with required notes, retry a rejected or failed phase, or approve despite a QA rejection with a written override reason (`src/swarm/review_policy.py`).
- Segregation of duties: the preparer of an audit cannot approve a gate, return work or override a QA rejection on it; the Gate 3 approver must differ from the Gate 2 approver.
- Hash-chained approval trail: every action (creation, approval, return, retry, override) is appended with a reviewer name, UTC timestamp and a SHA-256 digest of the artifact acted on, each entry chained to the one before it. `GET /api/sessions/{id}/trail/verify` recomputes the chain and reports whether it is intact; a separate anchor file (`TRAIL_ANCHORS_PATH`) also records the entry count and last hash to help detect entries cut from the end.
- Deleting an audit (`DELETE /api/sessions/{id}`) only works on drafts; anything past the first approved gate is kept.
- Generation provenance: each phase run records the provider/model, QA model, temperatures, CrewAI/app versions, a prompt fingerprint and outcome (`generation_runs` on `GET /api/sessions/{id}`), and gate approvals, retries, returns and overrides reference the run they acted on; this does not make LLM output replayable (see DECISIONS.md ADR-010).

**Audit methodology model**
- RACM schema with risks (likelihood/impact), controls (owner, frequency, nature, type, key-control flag, assertions/IT objectives, IPE), and test-of-design / test-of-effectiveness / substantive steps with population, sample size, sampling method and period of reliance.
- Working papers with separate test-of-design and operating-effectiveness conclusions per control (Effective / Exceptions noted / Ineffective / Not tested), exceptions, a preliminary-deficiency flag, an exact evidence quote and a vault ID.
- A draft engagement-level deficiency evaluation at Gate 3 (aggregation, compensating controls, likelihood x magnitude, classification), explicitly labelled as the reporting crew's draft for the auditor's judgement, not a conclusion.
- An OSCAL-inspired results structure for exported findings.

**Evidence and AWS checks**
- Read-only boto3 evidence tools: IAM account password policy, IAM users with MFA status, and S3 bucket public-access verdicts (PUBLIC / NOT_PUBLIC / UNKNOWN) combining bucket policy status, ACL grants and account/bucket-level Block Public Access.
- A minimal IAM read-only policy matching exactly what the tools call.
- Evidence vault: one JSON record per piece of evidence, AWS account-ID redaction, SHA-256 or keyed-HMAC digests, optional Fernet encryption, and a deterministic (non-LLM) check that every finding's quoted evidence verifies against the vault record it cites.
- A digest-migration command for evidence sealed before keyed digests existed.

**Evaluation**
- `tests/eval/` uses moto to seed a fresh in-memory AWS account with planted misconfigurations and checks the deterministic evidence tools against them (coverage, redaction, vault storage and quote verification), across password-policy, MFA and S3 public-access scenarios.
- That evaluates the evidence-collection layer only.
- An LLM-layer evaluation harness (`evals/`, [docs/EVALUATION.md](docs/EVALUATION.md)): 13 scenarios planted in simulated AWS with a draft answer key, and metrics led by the false-pass rate (plus false fails, "Not tested" correctness, ToE basis, citation faithfulness, coverage, QA catch rate on seeded bad working papers, deficiency-classification agreement and run-to-run consistency). It is tested offline in replay mode. No real-model results are published in this version, and the answer key has not yet been reviewed by the owner.

**Security and supply chain**
- Bearer-token auth on all `/api/*` routes, CORS allow-list, non-root API container, nginx security headers, and a refusal to start with `DEMO_MODE=1` in `production`/`staging`.
- Scope documents (PDF or text) are size-limited and wrapped as untrusted content before being added to a crew's input.
- CI runs pre-commit (ruff, bandit, detect-secrets, pip-audit), pyright, the pytest suite across Python 3.11–3.13, frontend lint/build/`npm audit`, and Docker builds; all GitHub Actions are pinned to commit SHAs and Dependabot tracks uv, npm, GitHub Actions and both Dockerfiles.

**UI and demo mode**
- FastAPI backend and React (Vite) frontend, with a findings board, RACM view, report view, approval-trail pane and export downloads (RACM/working-papers `.xlsx`, `report.md`, `oscal.json`).
- `DEMO_MODE=1` replaces the crews with fixed, clearly labelled demo artifacts so the full state machine, gates, trail and exports can be exercised with no LLM or AWS credentials.

Earlier history — including the initial audit-flow prototype, the introduction of QA gates, the evidence vault and the demo-mode UI — is in `git log`.
