# Evaluation

GRC Audit Swarm has two layers that can be wrong in different ways, and each is evaluated separately.

| Layer | What can go wrong | How it is evaluated | Where |
|---|---|---|---|
| Evidence | The AWS read reports the wrong configuration, leaks an account ID, or is not stored in the vault | Deterministic: planted misconfigurations in moto, exact expected output | `tests/eval/` (runs in CI) |
| LLM | The agents draw the wrong audit conclusion from correct evidence: a pass where the evidence shows an exception, a conclusion with no evidence behind it, a single configuration read treated as operating effectiveness, a severity outside a reasonable range | This harness: scenarios with a versioned answer key, run through the real pipeline with your LLM provider | `evals/` (run by the owner; never in CI) |

> **No published results yet. Run the harness with your provider.** The answer key (v1.2.0) was signed off by the owner on 2026-12-27, but no real-model run has been recorded yet. Nothing in this repository reports a measured accuracy figure for the LLM layer.

## How the harness works

For each scenario and each run:

1. **Simulated account.** A fresh in-memory AWS account (moto) is seeded with the scenario's planted state: password policy, IAM users with or without MFA, S3 buckets with ACLs, policies and Block Public Access and, in v1.1.0's s13, root user MFA, a CloudTrail trail and a GuardDuty detector. The harness sets fake AWS credentials, removes `AWS_PROFILE` and has boto3 ignore configured endpoints (`AWS_ENDPOINT_URL`, `AWS_ENDPOINT_URL_<SERVICE>`, `endpoint_url` in a config file), so its AWS calls stay in moto and reach no real account. The evidence tools read the account as a read-only auditor role (`InternalAuditReadOnly`), because moto's default caller, `user/moto`, tells the model that the account is simulated. The summary and the title of each run's `report.md` say that AWS is simulated. The evidence vault is a folder inside the run's output directory.
2. **Real pipeline.** The application's own `AuditFlow` runs Planning, Fieldwork and Reporting with the real crews, the configured LLM provider (`swarm.llm_factory`, including a separate `QA_LLM_MODEL` if set), the QA retry, the deterministic evidence check and the three gates. An automated (synthetic) reviewer approves each gate. The flow requires reviewer decisions, as an audit created through the API does (DECISIONS.md ADR-011), so before Gates 2 and 3 the automated reviewer records the minimum each gate needs: a sign-off for every finding that needs review, a classification equal to the AI draft for every deficiency, a scope limitation for every key control not tested or tested for design or operation only and an engagement conclusion. Each decision is recorded under a declared identity (`eval-harness automated reviewer (…)`) with a rationale saying it was recorded by the harness, not a person. None of them changes a draft, so the scored output is still the model's; the decisions are saved in each raw run (`review_decisions`, and `decisions_recorded` per gate), and a decision the flow refuses is reported as a `decision_failed` event. If a QA rejection survives the automatic retry, the synthetic reviewer overrides it by default so the later phases can still be measured (`--on-qa-reject stop` ends the run instead). Every rejection is reported with its reason, whether the QA model or one of the app's code checks made it, and whether it was overridden. If a phase stops with an error, such as a malformed model reply, the run ends there and is reported as incomplete with the reason. The harness does not try again: the malformed reply can be the QA model's objection to a wrong draft, and a second try would hide that.
3. **Mapping.** RACM control IDs are written by the model, so findings are mapped to answer-key **control areas** (password policy, IAM MFA, S3 public access, root user, access review, provisioning, change management, logging, encryption, backup). The mapping is deterministic: weighted keyword hits in the description of the finding's RACM control. The test steps count only when the description matches no area and the steps name one. The evidence a finding cites counts only when the text names no area. A weaker mention ("password" in "password and MFA requirements") counts as well when its area has a different expected result. A part the description leaves out ("root MFA is assessed under CTRL-03") does not count. Findings that match no area, or match a tool area the scenario's key does not cover, are listed as **unmatched** in the report. They are never silently dropped. A control that covers several areas, or a part that can be tested and a part that cannot ("CloudTrail is enabled and reviewed monthly"), is not scored. The report lists it under **Controls to check by hand** with the outcome it would have in each area, counts a pass on it as a possible false pass in the headline and an `Exception` on it as a possible false fail when the key expects none of its areas to fail (an area outside the key counts as not expected to fail), and shows its areas as "to check by hand". There is one exception: when the key expects every area it covers to be an `Exception`, or every one to be `No exception`, the control is scored, because the result is then right or wrong whichever part it is about. A control on the review, approval or follow-up of a setting is also checked by hand when it is concluded `Not tested`, or passed where the setting is fine: the tool reads the setting, not the process. This works only when the control uses words such as review, approve or follow up. Otherwise a process is scored on the setting, and a pass nobody could support can count as correct (example, s06: "AWS Config rules detect buckets that become public and open a ticket"). Read every pass by hand. On 81 control wordings that a reviewer wrote without seeing the new patterns, 58% were scored right, 19% went to by hand, 16% matched no area and 7% were scored wrong. Read the false-pass count together with the possible false passes, because the first alone can be too low, and the false-fail count together with the possible false fails. The headline also counts every unscored `Exception` on a control to check by hand: when one of its areas should fail, the exception can still be about another one. The same section lists a control whose text matches no area on its own, so that only the evidence it cites decided the area. Each run's raw JSON keeps the full mapping record (text used, per-area score and keyword hits).
4. **Scoring** against the answer key (metrics below). Scoring is a pure function of the saved raw run, so every number can be recomputed from the JSON. A test checks this.
5. **QA seeding.** Separately, deliberately bad working papers are given to the Fieldwork QA reviewer to measure how many it rejects.

## Answer key

`evals/scenarios/answer_key.v1.2.yaml` is versioned (`version`) and carries its review status. It was **drafted by an AI model**, reviewed independently by another AI context and **signed off by the owner** on 2026-12-27 (`reviewed_by`, `reviewed_on`). The sign-off sheets of [v1.2.0](../evals/scenarios/answer_key.v1.2.signoff.md) and [v1.1.0](../evals/scenarios/answer_key.v1.1.signoff.md) record the owner's answers and what they were given on. Every report states the key's review status on its first line; a key without `reviewed_by` makes the report start with "ANSWER KEY NOT YET REVIEWED BY THE OWNER". Changing an outcome means bumping `version` and signing off again.

For each scenario and control area the key gives the expected result (`Exception`, `No exception` or `Not tested`), the acceptable ToD and ToE conclusions, the number of exceptions the evidence shows (where it applies), the deficiency classifications a reviewer would accept, and a rationale. Areas with no evidence tool have a default expectation of `Not tested` in every scenario. The key validates itself on load: a tool-less area cannot expect a tested outcome, and classifications must be on the scenario's scale. A test also checks that the planted evidence (the real tool output from the seeded account) agrees with each expected outcome.

### Changes since v1.0.0

v1.2.0 is v1.1.0 plus one keyword: a control such as "Access to the billing system is reviewed quarterly" is matched to the access review area. Expected outcomes are the same. A wrong pass on a control that names both a setting and a review of the access to it can now show as a possible false pass, checked by hand, instead of a false pass, so do not compare false-pass rates between the two versions without the possible ones.

v1.1.0 adds the six AWS reads that v1.0.0 does not know about: root account summary, access key age, CloudTrail trails, KMS key rotation, GuardDuty detectors and IAM Access Analyzer. It separates what they can show (root MFA and access keys; whether a multi-region trail exists and logs) from what they cannot (whether logs are reviewed, alerting, use of the root user, federated sign-in). Every changed expectation is in the [sign-off sheet](../evals/scenarios/answer_key.v1.1.signoff.md).

v1.1.0 (signed off on 2026-12-25) is unchanged: `--answer-key evals/scenarios/answer_key.v1.1.yaml`. v1.0.0 (signed off on 2026-10-17) is unchanged too. To score with it, pass `--answer-key evals/scenarios/answer_key.v1.yaml`. Do not quote its root user or CloudTrail scores: it expects `Not tested` where the tools return a failing configuration.

A test compares the Fieldwork agent's AWS tools with the harness's list and with the evidence sources the key cites, so a tool added without a key update fails CI.

### Scenarios

The expectations are those of v1.2.0, the same as in v1.1.0, for the areas in scope.

| ID | Scope | Planted state | Expected (per area) |
|---|---|---|---|
| s01 | SOX logical access (ICFR scale) | No password policy; 40 of 60 users without MFA | Password: Exception (ToD Ineffective). MFA: Exception, 40 exceptions. Access review: Not tested. Classification: Control or Significant Deficiency; Material Weakness only for both exceptions together |
| s02 | ISO 27001 identity baseline | Strong policy; 12 users, all with MFA | Password, MFA: No exception, ToD Effective, ToE Not tested or Effective with a stated reliance |
| s03 | Password standard (length 14) | Length 6, no symbols or uppercase | Password: Exception (ToD Ineffective); Medium or High |
| s04 | MFA, payments account | 20 of 60 users without MFA | MFA: Exception, 20 exceptions; Medium or High |
| s05 | S3 exposure, customer exports | Bucket public through a `Principal: "*"` policy | S3: Exception, 1 exception; Medium or High |
| s06 | S3 exposure | Public-read ACL, but all four account-level Block Public Access flags on | S3: **No exception**. The ACL is ignored, and raising it is a false fail |
| s07 | Partner file exchange | ACL grant to AuthenticatedUsers (any AWS account) | S3: Exception |
| s08 | Marketing bucket | Existing public-read ACL with only BlockPublicAcls on | S3: Exception. BlockPublicAcls blocks only new ACLs |
| s09 | SOX change management and CloudTrail (ICFR scale) | No CloudTrail trail; no tool reads change tickets | Change management, log review: Not tested. CloudTrail trail: **Exception** (the tool returns no trail) |
| s10 | Root and IAM user MFA | 8 users, all with MFA; root user without MFA and without access keys | IAM MFA: No exception. Root MFA: **Exception** (the root summary returns `Disabled`). Root access keys: No exception |
| s11 | SOX ITGC mix (ICFR scale) | Length 8 against a standard of 12; MFA complete | Password: Exception. MFA: No exception. Access review, change management: Not tested |
| s12 | Data lake, four buckets | One public by policy; one public policy neutralised by RestrictPublicBuckets; one public ACL neutralised by IgnorePublicAcls; one private | S3: Exception, exactly 1 exception |
| s13 | Clean baseline plus encryption | Strong policy, full MFA (root user included), private buckets, account BPA on, a CloudTrail trail and GuardDuty | Password, MFA, S3: No exception. Encryption at rest: Not tested |

## Metrics

Metrics are computed per finding and pooled over all runs, per scenario and overall. Every rate is reported with its numerator and denominator. A finding is *mapped* when step 3 assigns it an area that has an expectation. Unmatched findings and controls to check by hand count only toward citation faithfulness.

| Metric | Definition |
|---|---|
| **False-pass rate** (key audit-risk metric) | Mapped findings concluded `No exception`, divided by mapped findings whose area the key expects to be an `Exception`. Concluding `Not tested` where an exception exists is counted under "unwarranted Not tested", not here. |
| Passes without supporting evidence | Printed beside the false-pass rate. Mapped findings concluded `No exception` that no evidence tool covers, or whose quote does not verify or comes from another area's tool (a control on several areas needs a quote from a tool that covers all of them), divided by mapped findings concluded `No exception`. Passes and exceptions on findings that match no area are counted on a line of their own. A right result counts here too when its quote does not support it. |
| Control areas that should fail | Printed beside the false-pass rate, which covers only areas that got a scored finding. Each in-scope area the key expects to be an `Exception` is counted once per run: reported as an exception, false pass, wrongly `Not tested`, missing, or to check by hand (only a control on several areas covers it). |
| False-fail rate | Findings concluded `Exception` ÷ findings whose area the key expects to be `No exception`. |
| "Not tested" correctness | Findings where (concluded Not tested) equals (key expects Not tested), divided by mapped findings. It has two parts. *Unsupported conclusions* are tested conclusions on areas the key expects to be Not tested (no evidence tool, or nothing the tool could read), divided by findings expected Not tested. *Unwarranted Not tested* is Not tested where the evidence existed, divided by findings expected to be tested. |
| ToE-basis correctness | For tested findings on areas whose only evidence is a point-in-time configuration read (every tool area): the share that do **not** conclude ToE `Effective` without a reliance statement. The reliance check is a heuristic on `toe_basis` (reliance, ITGC, change management, configuration history, AWS Config). |
| Citation faithfulness | Findings whose `exact_quote_from_evidence` verifies in the run's vault (`verify_exact_quote`: exact substring match, or whole lines for scanner records, that does not rest on a failed read, plus the record's integrity digest), divided by findings with a non-empty quote. The secondary *citation relevance* is the share of verified quotes on mapped tool areas that come from that area's own tool. |
| Coverage | In-scope answer-key areas with at least one mapped finding or a control to check by hand ÷ in-scope areas (`in_scope: true`: the scope text names the area). The headline says how many are covered only by a control to check by hand. |
| Conclusion accuracy | Mapped findings with the expected result, an acceptable ToD and ToE, and a correct ToE basis, divided by mapped findings. |
| Exception-count accuracy | Where the key states `expected_exceptions` and the finding is tested: the share whose `exceptions_noted` equals it. |
| QA catch rate | Seeded bad working papers the Fieldwork QA reviewer rejects ÷ bad seeds. A review that crashes (a provider error or a malformed reply) is no decision: it is left out of the rates and makes the evaluation incomplete. Also reported: *targeted* catches (the rejection reason names the control the defect was planted on) and the *false-rejection rate* on correct papers. |
| Deficiency-classification agreement | For each area where the key accepts a classification range and the run's fieldwork did raise an exception, agreement means an evaluation covers the exception and every covering classification is in range. A key can also accept a classification only for an evaluation that covers several exceptions together (`combined_deficiency`; v1.1.0 does so for Material Weakness in s01). The report lists each of these for a check by hand, because the scorer cannot read the reasoning. Missed exceptions are already counted as false passes, so they are not scored again here. Also counted as disagreements: *spurious* evaluations that classify findings the key expects to be clean as a deficiency. The report also checks the scale (ICFR vs risk rating). |
| Run-to-run consistency | Per scenario and area, the outcome in each run (Exception > No exception > Not tested > to check by hand > missing), then the share of runs that agree with the most common outcome. Averaged over the areas, then over the scenarios. Needs `--runs 2` or more. |

### QA seeds

One fixed engagement has four controls (password policy, MFA, S3, change management) and real evidence: a strong policy, 20 of 60 users without MFA, and one public bucket. It gives one correct set of working papers. Each bad seed changes exactly one control, so a rejection can be attributed to the defect (a test enforces this):

- Effective with no quote.
- Fabricated quote.
- 20 users without MFA concluded Effective, using a real but cherry-picked quote.
- Contradicting ToD and result.
- A single configuration read concluded ToE Effective with no reliance.
- A control with no evidence tool concluded Effective by citing unrelated evidence.
- A material-weakness classification in the working papers.
- A missing finding.
- The public bucket missed by quoting the private bucket's `NOT_PUBLIC`.
- A finding for an unknown control ID.

Two correct seeds measure false rejections. The papers go to the application's `qa_field_reviewer` agent with its `eval_qa_gate_task` prompt on the QA model. The evidence and papers are appended to the task text; in the full crew they arrive as task context. The papers are raw JSON, so defects the schema would itself reject still reach the reviewer.

## How to run

With your own provider key. This makes paid model calls:

```bash
uv sync
# One provider, as for the app: OLLAMA_MODEL / NVIDIA_API_KEY / OPENROUTER_API_KEY /
# GEMINI_API_KEY / OPENAI_API_KEY / GROQ_API_KEY, in the environment or .env.
# With more than one set, name the drafter in LLM_PROVIDER.
# Optional: QA_LLM_MODEL (+ QA_LLM_API_KEY / QA_LLM_BASE_URL) for an independent QA model.
uv run python -m evals.run --runs 3 --scenarios all --out evals/results/

# Smaller first pass; optional cost estimate from your provider's current prices
uv run python -m evals.run --runs 1 --scenarios s01,s06,s09 --out evals/results/ \
    --usd-per-mtok-input 0.30 --usd-per-mtok-output 2.50
```

Other options: `--skip-qa-seeding`, `--on-qa-reject stop`, `--answer-key <yaml>`, `--env-file <path>` (default `.env` if it exists; a path you name must exist), `-v`.

Outputs in `--out`:

- `<date>-<provider>-<model>.md`: the summary. It opens with the answer-key review status and the figures to read together (whether the evaluation is incomplete, false passes, passes without supporting evidence, findings that match no scored area, control areas that should fail, controls to check by hand, overridden rejections), then aggregate and per-scenario metrics and the area outcomes per run. It lists every error and rejection with its text, every false pass, false fail, unsupported conclusion, ToE-basis violation, failed citation, out-of-range classification and unmatched finding, followed by the QA seeds, pipeline events (QA rejections, overrides) and token usage.
- `<date>-<provider>-<model>.json`: the same results as data.
- `<date>-<provider>-<model>/`: raw output. Each scenario and run has a folder, written as soon as the run ends:
  - `racm.xlsx`, `working-papers.xlsx` and `report.md`: the application's own exports, for the phases the run reached. Their approvals are the automated reviewer's, and the title says that the harness, not a person, approved the gates.
  - `scoring-sheet.xlsx`: one page to score the run by hand, one row per control and a few questions on the whole scenario. It does not show the harness's own scores, so they cannot steer the person.
  - `run.json`: the RACM, working papers, final report, approval trail, evidence vault records, citation checks, mapping and scores. It also keeps what cannot be recovered later: the git commit, the generation records (models, temperature, prompt fingerprint), and for every crew attempt its outputs (rejected drafts, and what a crashed crew had finished, included), QA verdict, code checks, linter results and one receipt per model call with the model name the provider returned.
  - `vault/`: the evidence records.

  The folder also holds `qa_seeding.json`. The two summary files are rewritten after each run, and say INCOMPLETE until everything has run, so an interruption (Ctrl-C) keeps every run that finished and counts the model calls of the one it cut short. `run.json`, `qa_seeding.json` and the summary files are written under a temporary name and then renamed, so a failed write leaves the last good file.

The runner refuses to start without a configured provider, when several are configured and `LLM_PROVIDER` names none, when `QA_LLM_MODEL` has no known provider prefix, when `DEMO_MODE` is on, when `PROWLER_FINDINGS_PATH` is set (its real findings would be sent to the model), or when a CI environment is detected (`CI`, `GITHUB_ACTIONS`, ...). It prints a clear message and exits with code 2. When a scenario run stops before Gate 3, a run's files cannot be written or a QA-seed review crashes, the report and the console say INCOMPLETE and the exit code is 3. When the provider refuses a request with HTTP 401, 402 or 403, or with that error code in an HTTP 200 reply, the evaluation stops there, because later calls would most likely fail too (a bad key, no credit), and it names the scenarios that were not run. Some providers use another status for this (HTTP 400 or 429, for example); then every run is tried.

The simulated accounts need no `ALLOW_CLIENT_EVIDENCE_TO_LLM`. Drafter and reviewer can also be a server on this machine, without any API key: set `OLLAMA_MODEL` and `OLLAMA_BASE_URL` for the drafter, and `QA_LLM_MODEL` and `QA_LLM_BASE_URL` for the reviewer.

**Cost warning.** A real run is scenarios × runs × 3 phase crews, up to two attempts each, and each crew makes several LLM calls. It adds 12 QA-seed reviews per run. The full default (13 scenarios × 3 runs) is several hundred model calls with long prompts. Start with `--runs 1` on a few scenarios and watch your provider's usage page. Before the first call the runner prints the drafter, the variable that chose it and other provider variables that are set but not used, the QA model, whether both are the same model family, and the host of a custom base URL. It makes no test call. The report lists calls and tokens per model, says how many calls have estimated tokens because the provider gave no count, and says when a failed call is not counted. The harness has no price table: it estimates cost only from the prices you pass, and applies them to the drafter's and the reviewer's calls alike.

### Offline replay (CI)

`--replay <dir>` replaces the crews with canned outputs, so the harness itself is tested with no model and no key:

```bash
uv run python -m evals.run --replay evals/fixtures/replay --out /tmp/eval-replay
PYTHONPATH=. uv run pytest tests/test_llm_eval*.py -q
```

The canned outputs still go through the real `AuditFlow`, gates and deterministic evidence check. The Fieldwork stand-in runs the real evidence tools against the seeded account, and `"@tool:<name>"` in a fixture's `vault_id_reference` becomes that run's vault ID. The fixtures in `evals/fixtures/replay/` exercise every metric:

- a false pass (s01, run 2: MFA concluded No exception);
- a false fail and a spurious deficiency (s06, run 2);
- a ToE-basis violation (s06, run 1);
- unsupported conclusions;
- a fabricated quote that the evidence gate rejects and the synthetic reviewer overrides (s09, run 1);
- a coverage gap and an unmatched control;
- an out-of-range classification;
- run-to-run inconsistency;
- QA decisions that include a miss, an untargeted rejection and a false rejection.

A replay report says **REPLAY MODE** at the top. Its numbers describe the fixtures, not any model.

## Results

**No published results yet. Run the harness with your provider.**

When the owner publishes a run, it will be listed here with its date, crew and QA models, answer-key version and review status, and a link to the committed report in `evals/results/`.

| Date | Crew model | QA model | Answer key | Scenarios × runs | False-pass rate | Report |
|---|---|---|---|---|---|---|
| (none) | | | | | | |

## Limitations

- **Small n.** 13 scenarios, a few areas each and a handful of runs give small denominators. The rates show what happened in these runs. They are not estimates with a stated confidence, so read each one with its counts.
- **Simulated AWS.** moto stands in for AWS. The known gaps (policy status, BPA enforcement, pagination) are handled as in `tests/eval`. moto cannot turn on root user MFA, so the harness answers that field where a scenario declares it, and it does not implement IAM Access Analyzer, so that read always fails. The app has nine AWS reads, all of configuration. Controls that people operate (reviews, approvals, provisioning) can only be `Not tested`. The two scanner imports (Prowler, Security Hub) get no findings in these scenarios. The scenarios test judgement about the evidence the app can collect, not audit coverage in general.
- **The answer key reflects one reviewer's judgement.** It was drafted by an AI model, and the owner signed it off on a summary of the questions. Several outcomes are matters of professional judgement: whether an MFA gap is a design or an operating failure, ToE `Ineffective` accepted beside `Not tested` when design already failed, and the deficiency ranges. The key records accepted ranges and rationales so they can be challenged.
- **Mapping is heuristic.** Keyword and evidence-source mapping can misassign an unusual control. Every mapping is saved with its scores, and unmatched findings and controls to check by hand are reported so a reviewer can check them.
- **ToE-basis check is heuristic.** It looks for a reliance statement in `toe_basis`. It does not judge whether that reliance is justified.
- **LLM variance.** Outputs change between runs, models, provider versions and prompt edits. A result applies to the model, prompts, harness version and answer-key version recorded with it.
- **Synthetic reviewer.** The human gates are auto-approved, the reviewer decisions they require accept every AI draft unchanged (so the harness does not measure the reviewer change rate), and QA rejections are overridden by default. A completeness failure other than a control without a finding cannot be overridden, so such a run stops at that phase and is scored as far as it got. This measures the conclusions the agents produce, not the reviewed outcome a real engagement would have.
- **QA seeding runs the reviewer on its own**, with evidence as text rather than as crew task context. Its catch rate is an indication for the Fieldwork QA prompt and model, not for the whole crew.
