# Architecture

## How it works

The workflow runs three zero-framework phase pipelines in sequence (`src/swarm/crews/_compat.py`, `src/swarm/llm_gateway.py`). Each phase runs deterministic audit-methodology linters (`src/swarm/linters.py`) and a fail-closed QA reviewer (optionally on a disjoint model family via `src/swarm/model_routing.py`), and each phase ends at a human gate.

| Phase | Agents | Output |
|---|---|---|
| 1. Planning | Audit Director, Regulatory & Threat Analyst, Risk & Threat Specialist, Senior IT Auditor, Quality & Pushback Reviewer | RACM: up to 8 risks rated for likelihood and impact; per control its owner, frequency, nature, type, key-control flag, assertions / IT objectives and IPE (information produced by the entity: the reports and data the control relies on); test-of-design, test-of-effectiveness and substantive steps, plus population, sample size, sampling method and period of reliance. The prompt lists the evidence tools selected for the audit and asks to keep what they can show in full in separate controls from documents, walkthroughs, approvals and reviews |
| 2. Fieldwork | Field Evidence Collector (AWS tools), IT Field Auditor, Execution QA & Pushback Reviewer | Working papers: one finding per control, with separate test-of-design and operating-effectiveness conclusions (Effective / Exceptions noted / Ineffective / Not tested), exceptions, a result, a preliminary-deficiency flag, an exact evidence quote and a vault ID. "Not tested" when no evidence tool covers the control; a point-in-time configuration read counts as design evidence only |
| 3. Reporting | Audit Engagement Manager (deficiency evaluation), Lead Report Writer, Chief Audit Executive (executive summary), Reporting Tone & QA Reviewer, Compliance Documentation Engineer; 5 tasks, the tone QA last. The final report is assembled in code | A draft engagement-level deficiency evaluation (aggregation, compensating controls, likelihood x magnitude; control deficiency / significant deficiency / material weakness for SOX / ICFR scopes, otherwise Low / Medium / High) for the auditor to judge at Gate 3, the report narrative, executive summary, and (via a separate deterministic converter — see [OSCAL export](#oscal-export) below) an OSCAL Assessment Results document |

**What each phase receives.** The RACM drafter works from the Risk Specialist's ranked risk list. Fieldwork receives a compact per-control test plan from the approved RACM; the field auditor also sees the collector's raw tool output with vault IDs, and fieldwork QA checks the working papers against both. Reporting receives the scope, a summary of the RACM (risks and controls) and the approved working papers; the deficiency evaluation runs first and the writer and the tone QA work from it. `tests/test_prompt_inputs.py` checks that every placeholder in the crews' YAML prompts is filled by the inputs the flow passes.

**QA gates (automatic).** QA reviewers run at temperature 0. The other agents run at 0.1. Claude and OpenAI reasoning models are called without a temperature. If QA rejects the output, or its answer cannot be parsed, the phase counts as rejected: QA fails closed. The flow then re-runs the crew once with the rejection reason added to the drafting prompt. This happens in all three phases. A second rejection stops the phase in `QA_REJECTED_PHASE_n` and keeps the rejected draft for review. A crew error stops it in `ERROR_PHASE_n`.

**Deterministic evidence check (Fieldwork).** After the QA agent, every finding's quote is checked in code against the evidence vault record it cites; no model is involved. A finding with an empty quote passes only if it concludes the control was "Not tested". A quote shorter than 15 characters, counting each run of whitespace as one, never verifies: a fragment such as `"users": 60` would match almost any payload by chance, so it proves nothing about the record it cites. A quote that does not verify counts as a QA rejection whose reason lists the control IDs, so it goes through the same automatic retry and, if it fails again, stops in `QA_REJECTED_PHASE_2`. A supervisor can still override it with a written reason; the override records which controls were accepted unverified and a digest of the working papers it applies to. Approving Gate 2 re-runs the check and is refused (409) if a quote no longer verifies and was not accepted by an override of those exact working papers.

**Support for a pass (Fieldwork).** Next to the quote check, code refuses a "No exception" that cites an AWS record in which any read failed or whose verdict is failing or unknown, quotes such a verdict or a value that fails, quotes one user or bucket that passes without its name while another fails, quotes no tested value, or quotes scanner output without a finding that passed or with one that did not (`unsupported_passes` in `src/swarm/evidence.py`; the rule and its cost are in [ADR-002](../DECISIONS.md)). If the control has a tolerance whose basis is proven, code also counts the failures in the cited record, writes them with the limit into the finding (`counted_failures`, `src/swarm/tolerance.py`) and refuses the pass, whether they are within the limit or above it; it never changes the conclusion. The findings board and the exports state these numbers with the limit. The check has the same retry and Gate 2 re-check as an unverified quote, but an override accepts it in its own trail field (`unsupported_passes`), and Gate 2 judges the conclusion of record, after reviewer decisions. For each pass, code also counts what fails in the whole cited record, or in the scanner check it quotes (`failure_note`), and states it on the finding and in the exports, computed on reading. Partial and failed collection is shown on the finding, in the weak-evidence summary at Gate 3, and in `working-papers.xlsx`, `report.md` and `oscal.json`.

**Completeness check (every phase).** After the QA agent, code compares the IDs in the artifact with the artifacts it depends on (`racm_completeness`, `papers_completeness` and `deficiency_completeness` in `src/swarm/linters.py`; the parts of rules D1, D4 and D6 that are exact comparisons). These failures always block, whatever `AUDIT_STRICT_LINTER` says: a RACM without controls, a RACM control without a finding, a finding for a control outside the RACM, a duplicate control ID in the RACM or the working papers, a duplicate deficiency ID, a blank or padded control or deficiency ID, a control ID with a comma, a deficiency that refers to a finding that does not exist, and an Exception that no deficiency covers. Exceptions are judged on the working papers after the reviewer's Gate 2 decisions. A failure takes the same path as a QA rejection: one automatic retry with the reason, then `QA_REJECTED_PHASE_n`. The check fails closed if it cannot run, and it runs again when a gate is approved, over every artifact up to that gate, so an audit saved by an older version is covered. A failure in the plan cannot be repaired after Gate 1 and needs a new audit; a failure in the working papers found at Gate 3 can be sent back to fieldwork. The exception is the form of a control ID: blank, padded and comma IDs, and IDs that differ only in case, surrounding spaces or Unicode form, are refused up to Gate 1, and an audit already past it can finish with the IDs it has.

A supervisor can override only one of these failures: a RACM control without a finding. The override records the control IDs (`missing_findings`; comma-joined, or a JSON list when an ID itself is blank or contains a comma) with the digest of those exact papers. The control then counts as "Not tested" everywhere (effective view, the reporting crew's input, the exports): if it is a key control Gate 2 asks for a sign-off or challenge, and key or not Gate 3 asks for a scope limitation. The others cannot be overridden, because no reviewer decision could settle them; the phase has to be retried. Where an older audit already holds a duplicate, the effective view uses the more adverse of the copies.

All other linter rules are advisory: their result is recorded on the generation run and blocks only with `AUDIT_STRICT_LINTER=1`. If the linter itself crashes outside strict mode, the run records that it did not run (`linter_passed: null`), not that it passed.

**Final report assembly (code, not a model).** `assemble_final_report` (`src/swarm/crews/reporting_crew.py`) copies the draft, the executive summary, the deficiency evaluation with its scale and the OSCAL section from the task outputs into the final report. The tone QA runs after all of them and has all four in its context, so the report a person sees at Gate 3 is the text QA reviewed. `compliance_tone_approved` is the verdict of the tone QA alone: `false` if QA rejected the draft, `true` if QA approved it and only a code check (completeness, or the linter in strict mode) rejected it. A supervisor override does not change it. A blank draft or summary, or a missing evaluation, gives no report: the phase stops in `ERROR_PHASE_3` if QA approved, and otherwise goes through the QA retry and ends in `QA_REJECTED_PHASE_3` with nothing to override if the second attempt is rejected too.

**What the automatic retry sees.** In every phase the retry gets the reason for the rejection. In Planning and Reporting it also gets the draft that was rejected, with the instruction to change only what the rejection names and what must change with it. The plan goes to the task that writes the plan, the deficiency evaluation to the task that writes the evaluation, the report to the report writer and the executive summary to the summary writer; the other tasks, the QA reviewer included, are not told about it. The draft is whole, never shortened, sits between "untrusted" markers like an uploaded document, and is masked with the rest of the prompt. It is not stored anywhere new. Four cases work without it: Fieldwork, whose retry reads the evidence again; a draft that could not be assembled; `ollama` and `groq` as the drafting provider, because Ollama can cut a long prompt without an error and Groq's free tier refuses one; and the first attempt of a retry or rework started by a person, which writes the document again from the reason and the notes. With another provider a prompt that is too long ends the phase in `ERROR_PHASE_n` with the provider's error.

**QA independence (optional).** By default the QA reviewers use the same provider and model as the agents whose work they check, so they share its blind spots: a QA approval from the same model is not an independent review. `QA_LLM_MODEL` (with optional `QA_LLM_API_KEY` and `QA_LLM_BASE_URL`) gives the QA reviewers a different model through `get_qa_llm()` in `src/swarm/llm_factory.py`. A different model is still not a human reviewer.

**Human gates.** An explicit state machine (`src/swarm/state/machine.py`) decides which moves are allowed. Any other move raises `InvalidTransitionError`, which the API returns as HTTP 409 (for example, approving the same gate twice). At each gate a reviewer can:

- **Approve.** Gates 1 and 2 start the next phase. Gate 3 marks the audit `COMPLETED`. A gate with no artifact to approve is refused, and so is one without an approval in force of each earlier gate.
- **Return for rework** (`POST /api/sessions/{id}/return`) with required review notes. The phase re-runs, and the notes are passed to the crew the same way a QA rejection reason is. At Gate 3 the same endpoint with `phase: 2` and `gate: 3` sends the audit back to fieldwork: the report draft is dropped, Gate 2 must be approved again, and decisions on papers or a report that changed, management responses included, have to be entered again.
- **Retry** a QA-rejected or failed phase. The crew gets the latest QA rejection reason and, if the phase was returned for rework, the review notes again. A phase that was running when the API stopped is moved to `ERROR_PHASE_n` at the next start, so it can be retried too. After Ctrl+C the old process may still finish that phase. If nobody has acted on the audit since, its draft is stored and shown after the next restart, and a retry replaces it; otherwise its result is refused.
- **Approve despite the QA rejection** (supervisor override). This requires a written reason and does not skip anything: the phase moves to its normal human gate, which still has to be approved. It is refused (409) for a completeness failure that no reviewer decision could resolve (see the completeness check above).

**Segregation of duties.** Every audit records who prepared it (`prepared_by`, required when the audit is created). The preparer cannot approve a gate, return work or override a QA rejection on that audit; the preparer may retry a phase. The Gate 3 (report) approver must be a different person from the Gate 2 (fieldwork) approver; after a return to fieldwork, from the approver of the new working papers. Names are compared ignoring case, extra whitespace, punctuation (such as trailing dots), invisible format or control characters, Latin/Greek/Cyrillic combining diacritics, compatibility forms and Latin lookalike letters. The policy is in `src/swarm/review_policy.py`. By default these checks work on names as typed: the API has one shared token and cannot tell people apart, so they prevent accidental self-review and make it visible, but they do not stop someone who types another name. With per-reviewer tokens (`REVIEWER_TOKENS_FILE`, `src/api/reviewer_tokens.py`, DECISIONS.md ADR-012) the name comes from the `X-Reviewer-Token` header instead, and every trail entry and decision records whether its identity was `declared` or `authenticated`. Audits created before `prepared_by` existed have no preparer, so only the Gate 2 / Gate 3 rule applies to them.

**Self-review mode (opt-in).** The two-person rule above is the default for every audit. When creating an audit, the caller may explicitly set `self_review: true` with a required written `self_review_reason` (at most 4,000 characters, at least one letter or digit, no invisible or control characters or Hangul fillers other than whitespace). Both are stored on the state and in the chained `audit_created` trail entry; the first `audit_created` entry is authoritative so neither can be toggled after creation. With `self_review` off, supplying a reason is rejected with 422. When on, the preparer may approve Gates 1–3, override QA rejections, return work for rework, and record reviewer decisions; every such action by the preparer is stamped `self_reviewed: "true"` in the trail (same-person matching uses `normalise_identity`, for both declared and token-authenticated identities; `retry` and `audit_created` are not marked). `report.md`, `oscal.json`, and the report view in the UI carry an IIA 15.1 disclosure stating that self-review mode was enabled and recording the creation reason, and `racm.xlsx` / `working-papers.xlsx` include `Self-review mode` and `Self-review reason` rows on the info sheet; audits without self-review omit them. See DECISIONS.md ADR-015.

**Approval trail.** Each action is recorded with the gate, the reviewer's name as entered, a UTC timestamp, the action (`audit_created`, `gate_approval`, `return_for_rework`, `retry`, `qa_override` or `review_decision`) and, where relevant, the notes, the override reason, the QA rejection it overrode and a SHA-256 digest of the artifact approved or accepted. Entries are only appended, and each one is hash-chained to the one before it (`prev_hash`, `entry_hash`); with `VAULT_ENCRYPTION_KEY` set the chain uses HMAC-SHA256 with a key derived from it for this purpose. `GET /api/sessions/{id}/trail/verify` (also shown in the session detail) recomputes the chain. It detects an edited entry, reordered entries, a removed entry other than the last one, an approved artifact that changed after approval, and a `COMPLETED` audit without the approvals it needs. New working papers are accepted only with the entry that returned the approved ones from Gate 3. With the key, it also detects an editor who recomputed every hash without the key. On its own it does not detect entries cut from the end of the trail — see [Security and data handling](SECURITY-AND-DATA.md) for the anchor file that helps with that. Trails from before chaining are reported as "unchained (legacy)".

Known limits of saving: the lock on the sessions file works within one process, so two API processes that write at the same moment can still lose a write. An anchor that could not be written is logged and made up for only by the audit's next save, so the last approval of an audit can stay unanchored.

**Reviewer decisions.** A reviewer records their own judgement as append-only decisions (`POST /api/sessions/{id}/decisions`, `src/swarm/review_decisions.py`) instead of editing the AI drafts, which never change: a `sign_off` or `challenge` per finding at Gate 2; at Gate 3 a `classify` per deficiency, a `scope_limitation` for a key control not tested or tested for design or operation only, the `engagement_conclusion`, and an optional five-part `writeup` (criteria, condition, cause, effect, recommendation); and management responses, transcribed by the auditor, at Gate 3 or after completion. A correction is a new decision that names the one it `supersedes`; a decision made on a draft that was later reworked becomes stale and no longer counts. The **effective view** (the draft plus the active decision for each subject, `GET /api/sessions/{id}` as `effective`) is what the report, the working-papers spreadsheet and the OSCAL export render, with the AI draft shown alongside where the reviewer departed from it. For audits created through the API, Gate 2 needs a sign-off or challenge on every exception and every key-control finding, and Gate 3 needs every classification, scope limitation and the engagement conclusion (a RACM control without a working paper needs its scope limitation on every audit, however it was created); a refused approval returns 409 with the list of missing decisions. Each decision is a chained `review_decision` trail entry with its digest, and a gate approval seals that phase's decisions, so a decision edited, removed or added outside the flow shows up in trail verification. Who may decide what and when is set by named policy defaults, confirmed by the owner, in `src/swarm/review_policy.py` (see DECISIONS.md ADR-011); identities are declared unless per-reviewer tokens are configured (ADR-012). `scripts/demo_walkthrough.py` runs a demo audit through the API with example decisions and writes the four exports (used to regenerate `docs/sample-run/`).

**Generation provenance.** Each attempted phase run records the provider/model the drafting agents used, the QA model, both temperatures (null when none was sent), the agent-runtime and app versions (the runtime label is stored in the `crewai_version` field, a legacy name kept so stored runs and API clients keep working), a fingerprint of the prompt files (and any active domain skill) in play, timestamps, attempts made, whether it was a demo run, where the evidence came from and whether client evidence was allowed (ADR-014), and its outcome (`GET /api/sessions/{id}` as `generation_runs`). A gate approval, return, retry or override references the run it acted on, so the trail ties each review action to exactly what was reviewed. Evidence records also carry non-sensitive collection metadata (AWS region, the API operation called, the tool name, the app version, and — for the S3 tool — the caller's ARN with the account ID redacted), folded into the same integrity digest as the payload. None of this makes a run replayable: LLM output is not deterministic even from an identical provider, model, prompt and temperature. See DECISIONS.md ADR-010 for exactly what is and is not proven by this record.

**Deleting audits.** `DELETE /api/sessions/{id}` only deletes drafts. Once any gate has been approved or the audit is completed it returns 409, so signed-off work and its trail are kept.

```mermaid
flowchart TD
    scope(["Audit scope and optional scope document"]) --> p1

    p1["Phase 1 Planning crew drafts the RACM"] --> qa1{"QA reviewer"}
    qa1 -- "rejected: one automatic retry with the reason" --> p1
    qa1 -- "rejected again" --> r1["QA rejected phase 1"]
    qa1 -- "approved" --> g1{{"Human gate 1"}}
    g1 -- "return for rework with review notes" --> p1
    r1 -- "human retry with stored QA reason" --> p1
    r1 -- "supervisor override with written reason" --> g1

    g1 -- "approve" --> p2["Phase 2 Fieldwork crew collects AWS evidence and writes working papers"]
    p2 --> qa2{"QA field reviewer"}
    qa2 -- "rejected: one automatic retry with the reason" --> p2
    qa2 -- "rejected again" --> r2["QA rejected phase 2"]
    qa2 -- "approved" --> g2{{"Human gate 2"}}
    g2 -- "return for rework with review notes" --> p2
    r2 -- "human retry with stored QA reason" --> p2
    r2 -- "supervisor override with written reason" --> g2

    g2 -- "approve" --> p3["Phase 3 Reporting crew writes the report and OSCAL export"]
    p3 --> qa3{"Tone and QA reviewer"}
    qa3 -- "rejected: one automatic retry with the reason" --> p3
    qa3 -- "rejected again" --> r3["QA rejected phase 3"]
    qa3 -- "approved" --> g3{{"Human gate 3"}}
    g3 -- "return for rework with review notes" --> p3
    g3 -- "back to fieldwork with review notes" --> p2
    r3 -- "human retry with stored QA reason" --> p3
    r3 -- "supervisor override with written reason" --> g3

    g3 -- "approve" --> done(["Completed: report, exports and approval trail"])
```

**Evidence.** The Field Evidence Collector calls nine read-only boto3 tools: IAM password policy, IAM users with MFA status, IAM root account summary, IAM access key age/rotation, S3 buckets with a PUBLIC / NOT_PUBLIC / UNKNOWN verdict per bucket (from the bucket policy status, ACL grants, and account- and bucket-level Block Public Access), CloudTrail multi-region trails, KMS CMK rotation, GuardDuty detectors, and IAM Access Analyzer — plus optional Prowler JSON and AWS Security Hub findings imports. A read that is denied makes the verdict UNKNOWN rather than a guess, and is recorded as a failed collection that no finding can quote. Each result has AWS account IDs redacted and is written to the evidence vault, and the agent receives a vault ID with the output, unless collection failed. The field auditor must quote evidence exactly. The UI checks each quote against the vault and shows "Quote verified in vault" or "Quote not verified". The cited record can be opened from the finding, the Vault pane and the weak-evidence summary, with the quote highlighted in its text.

**Outputs.** The UI shows the RACM, a findings board with per-finding vault checks, the report and the approval trail. At Gate 3 and after completion the report opens first, headed by a summary of weak evidence (quotes that do not verify in the vault now, a QA override of the fieldwork, controls without a working paper) that links to the findings and names what could not be checked, and the findings board and the RACM can be opened beside it without the controls of the gates already passed. `report.md` lists, one line per control, the quotes that were accepted by override or do not verify at export, and says so if the working papers could not be read. Five downloads are available once the artifact exists (`GET /api/sessions/{id}/export/...`): `racm.xlsx`, `working-papers.xlsx`, `report.md`, `oscal.json` and `evidence.zip` (the evidence records the findings cite, see DECISIONS.md ADR-002). Spreadsheet cells are sanitized against formula injection.

**Scope documents.** A new audit can include a PDF or text scope document (up to 5 MB, 30 PDF pages and 20,000 extracted characters). The extracted text is wrapped in delimiters that label it as untrusted user-supplied content. This reduces prompt-injection risk but does not remove it. The human gates are the control that matters.

## OSCAL export

`GET /api/sessions/{id}/export/oscal.json` is a real OSCAL 1.2.1 Assessment Results document, built by a deterministic converter (`src/swarm/oscal_ar.py`) from the gate-reviewed RACM, working papers, deficiency evaluation and approval trail — not the LLM's own `oscal_sar` output dumped as-is. It is validated in the pytest suite (`tests/test_oscal_ar.py`) against NIST's official OSCAL 1.2.1 assessment-results JSON schema (vendored in `tests/fixtures/oscal/`, see its README for source and license), and it was loaded once, by hand, in compliance-trestle 5.1.0 (trestle is not a project dependency). Audit-specific conclusions — test-of-design / test-of-effectiveness results and deficiency classification — are recorded as props under the project's own namespace, since OSCAL has no native field for them.

What it does not cover: there is no OSCAL assessment plan, system security plan, catalog or profile — control IDs are the engagement's own RACM IDs, not catalog IDs. Schema validation does not check OSCAL's Metaschema constraints or FedRAMP-specific rules; no external OSCAL validator runs in CI. See DECISIONS.md ADR-005 for the full mapping and limits.

## What I built vs what the runtime layer provides

| The runtime layer provides | This project adds |
|---|---|
| Agent, task and crew abstractions through a small compatibility layer (`src/swarm/crews/_compat.py`, which replaced CrewAI, see DECISIONS.md ADR-013); sequential execution; LLM calls through an httpx gateway; parsing task output into Pydantic models | The audit state machine, three human gates, retry and supervisor-override actions, and the approval trail |
| | Fail-closed QA gates and the automatic retry that feeds the rejection reason back, in every phase |
| | The evidence vault: account-ID redaction, SHA-256 or keyed HMAC digests, optional encryption, exact-quote verification, and a digest migration command |
| | Read-only AWS evidence tools (boto3) and the matching minimal IAM policy |
| | Audit schemas: RACM with design/effectiveness/substantive steps, working papers, and the OSCAL Assessment Results export |
| | Generation provenance: recorded model/prompt versions per run, linked from the approval trail |
| | Prompt wiring between phases (ranked risks, RACM, working papers, findings index) and the tests that check it |
| | FastAPI backend, React UI, exports, scope-document handling and DEMO_MODE |
| | The test suite, CI, container setup and security tooling |

## Project structure

```
src/
  swarm/
    audit_flow.py        # AuditFlow: runs the phases, QA retry, gates, approval trail, provenance
    prompt_inputs.py     # Compact prompt-input builders passed between phases
    provenance.py        # GenerationRun provenance and prompt fingerprinting
    trail.py             # Hash-chained approval trail and verification logic
    linters.py           # Deterministic audit-methodology linters (D1-D4, D6-D14), distortion traps, anti-slop
    model_routing.py     # Model-family detection and disjoint-family checks
    llm_gateway.py       # Direct httpx structured LLM gateway with LLMCallReceipt hashes
    llm_factory.py       # LLM provider selection and QA model configuration
    client_evidence.py   # Whether evidence may go to a model; tells the AWS emulator from a real account
    sampling.py          # AICPA minimum sample-size floor by control frequency
    review_policy.py     # Segregation of duties and reviewer-decision policy
    review_decisions.py  # Reviewer decisions: validation, effective view, gate preconditions
    state/
      machine.py         # AuditStateMachine: allowed transitions, InvalidTransitionError
      schema.py          # AuditState (incl. review_decisions), GenerationRun
      repository.py      # Save / load a flow with its artifacts
    crews/               # PlanningCrew, FieldworkCrew, ReportingCrew, zero-framework _compat runtime
    config/              # YAML agent and task prompts per crew; MCP server config
    tools/
      aws_checks.py      # 9 read-only boto3 evidence collectors (shared with the MCP server)
      aws_tools.py       # Agent tool wrappers: redaction and vault registration
      findings_checks.py # Prowler (OCSF/legacy) and Security Hub (ASFF) parsers and normalizers
      findings_tools.py  # Agent tool wrappers for Prowler and Security Hub findings
    evidence.py          # Evidence vault, redaction, quote check, migrate-digests
    schema.py            # RACM, working paper, final report, oscal_sar and reviewer-decision models
    oscal_ar.py          # Deterministic converter: gate-reviewed artifacts -> OSCAL 1.2.1 Assessment Results
    demo.py              # DEMO_MODE stand-in crews and labeled demo artifacts
    mcp_server.py        # Standalone MCP server exposing the 9 AWS reads (redacts account IDs; no vault)
    session_manager.py   # Session file persistence
    skill_loader.py      # Loads domain skill prompts from skills/
  api/
    main.py              # FastAPI app, auth, CORS, upload size limit
    auth.py              # Bearer-token check
    reviewer_tokens.py   # Optional per-reviewer token store, verification, and CLI
    origin_check.py      # Cross-site write protection (Origin / Sec-Fetch-Site)
    executor.py          # Thread pool for phase jobs
    job_store.py         # Job status tracking
    models.py            # Request/response models
    routers/             # sessions (gates, retry, override), exports, phases (jobs, stream),
                         # evidence, imports (Prowler upload), config
    exports.py           # xlsx / Markdown / OSCAL JSON builders with formula-injection sanitizing
    evidence_export.py   # evidence.zip: cited vault records with their digests
    scope_document.py    # PDF and text scope-document extraction and wrapping
frontend/                # React + Vite UI, served by nginx in Compose (nginx.conf.template)
skills/                  # Domain skill prompts (AWS, ITGC, ISO 27001, SOC 2 TSC, PCI DSS, HIPAA, GDPR)
scripts/
  demo_walkthrough.py    # Drives a DEMO_MODE audit through the API and writes sample exports
  seed_aws_emulator.py   # Seeds local Moto AWS emulator (--profile misconfigured | hardened)
tests/                   # pytest suite; tests/eval/ holds the moto evidence-layer evaluation;
                         # tests/fixtures/oscal/ vendors the NIST OSCAL 1.2.1 schema
evals/                   # LLM-layer evaluation: scenarios, signed-off answer key, runner, metrics, replay fixtures
run_monitor.py           # Headless run of all three crews
aws_safety_heartbeat.py  # Checks a lab AWS account for running EC2 / RDS resources
Dockerfile, docker-compose.yml, docker-compose.emulator.yml
```

## Testing and CI

```bash
uv sync
PYTHONPATH=. uv run pytest tests/ -q --cov=src   # unit and API tests with coverage
uv run pre-commit run --all-files                  # ruff, bandit, detect-secrets, hygiene
uv run pyright src/                                # type check
cd frontend && npm ci && npm run lint && npm run build

# Headless run of the real crews, without the API or UI (needs an LLM provider)
uv run python run_monitor.py                 # all three phases
uv run python run_monitor.py --phase1-only   # Planning only
uv run python run_monitor.py --skip-aws      # mock working papers instead of the Fieldwork crew
```

On a real AWS account, `run_monitor.py` stops at Fieldwork unless `ALLOW_CLIENT_EVIDENCE_TO_LLM=1` is set (see [Client evidence and models](SECURITY-AND-DATA.md#client-evidence-and-models)). The AWS emulator and `--skip-aws` do not need it.

The tests use mocked crews, LLMs and AWS clients (MagicMock, botocore Stubber, and moto for the evidence-layer evaluation in `tests/eval/`). They cover the state machine and gates, QA fail-closed behavior and retries, prompt wiring, the evidence vault and redaction, the AWS tools, the LLM factory, session persistence, the OSCAL export against the vendored NIST schema, generation provenance, and the API (gates, retry and override, exports, scope upload, DEMO_MODE, and a 404 for streaming an unknown session's event stream, which also fixes unbounded queue growth for ids nobody created). The offline tests of the LLM-evaluation harness are part of the same suite. The frontend has its own tests (Vitest and React Testing Library; `npm test` in `frontend/`).

### Evidence-layer evaluation

`tests/eval/` checks the deterministic evidence collection against planted misconfigurations. Each scenario seeds a fresh in-memory AWS account ([moto](https://github.com/getmoto/moto)) with a known configuration, runs the real agent evidence tools, and checks three things: the evidence matches what was planted, the output contains no account ID, and the output is in the evidence vault with an exact quote that verifies.

```bash
PYTHONPATH=. uv run pytest tests/eval -v      # add -s to print the scenario scorecard
```

| Scenario | Expected evidence |
|---|---|
| No account password policy | Finding: no policy set |
| Weak policy (length 6, no symbols) / strong policy (length 14, all character types, rotation, reuse) | Policy values reported exactly |
| 60 IAM users, every third with a virtual MFA device | Yes / No per user |
| Private bucket; bucket policy granting only the owner account | NOT_PUBLIC |
| ACL grant to AllUsers (READ; READ and WRITE) | PUBLIC, with each grant as a reason |
| ACL grant to AuthenticatedUsers (any AWS account) | PUBLIC |
| Bucket policy with `Principal: "*"` | PUBLIC |
| Public policy, bucket-level RestrictPublicBuckets on | NOT_PUBLIC, with a note |
| Public ACL, account-level IgnorePublicAcls on | NOT_PUBLIC, with a note |
| Public ACL, all four bucket-level BPA flags on | NOT_PUBLIC |
| Public ACL, only BlockPublicAcls on (blocks new ACLs, not existing ones) | PUBLIC |
| Partial bucket-level BPA, nothing public | NOT_PUBLIC (the old check flagged this) |
| Account ID inside a bucket name | Redacted in output and vault |

moto does not implement everything faithfully. `GetBucketPolicyStatus` returns no `IsPublic` value, moto accepts public ACLs and policies that Block Public Access would reject, it returns only one grant for the `public-read-write` canned ACL, and it does not paginate `ListUsers`. The test module lists how each gap is handled, and `tests/test_aws_checks.py` covers those branches (policy status, access denied on each read, pagination markers) with botocore Stubber against the real AWS API models. For policy scenarios, the scenario states the `IsPublic` value AWS returns for the planted policy, so those rows test how the tool combines that value with the ACL and Block Public Access, not AWS's policy evaluation.

This does not evaluate the LLM agents; the LLM-layer harness in [docs/EVALUATION.md](EVALUATION.md) does.

CI (`.github/workflows/ci.yml`) runs on every push and pull request to `master`:

- pre-commit hooks (ruff lint and format, bandit, detect-secrets, file hygiene);
- pyright on `src/` and `evals/`;
- pytest on Python 3.11, 3.12 and 3.13, failing below 90% coverage;
- bandit, and pip-audit against the exported `uv.lock` requirements (the ignored advisories are listed and explained in the workflow);
- frontend lint, tests, build and `npm audit --audit-level=high`;
- Docker builds for both images and `docker compose config`. The API image runs Python 3.13, the newest version the test matrix covers.

All GitHub Actions are pinned to commit SHAs. A dependency-review workflow runs on pull requests, and Dependabot tracks uv, npm, GitHub Actions and both Dockerfiles. Python 3.14 is not supported yet: the project declares `requires-python >=3.11,<3.14`, CI tests 3.11 to 3.13, and Dependabot is told not to propose 3.14.

See [docs/EVALUATION.md](EVALUATION.md) for the evidence-layer and LLM-layer evaluation harnesses.
