# GRC Audit Swarm

[![CI](https://github.com/tvobrachini/grc-audit-swarm/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/tvobrachini/grc-audit-swarm/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.11 | 3.12 | 3.13](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue.svg)](pyproject.toml)

Give it a scope such as "AWS IAM and S3 access controls" and it drafts the RACM, tests the controls against read-only AWS evidence, and drafts the report. A named reviewer approves, returns or overrides each phase, and every action is recorded in a hash-chained trail.

**Status: research prototype.** The evidence layer is measured in CI; no real-model evaluation results are published yet, so no accuracy, precision or time-saving claim is made for the LLM layer. See [Evaluation and results](#evaluation-and-results) and [Limitations](#limitations).

> [!IMPORTANT]
> **Disclaimer:** This repository is an independent, personal open-source research and engineering project developed on personal time. It is not affiliated with, sponsored by or endorsed by any current or past employer.

![Demo: creating an audit, working through the three approval gates in DEMO_MODE, and reaching a completed audit with an intact trail and exports](docs/demo.gif)

The GIF above is a `DEMO_MODE=1` walk-through: a preparer starts an audit, Gate 1 is returned for rework with reviewer notes and then approved, Gate 2 shows a fieldwork finding with its evidence quote verified against the vault, Gate 3 shows the draft deficiency evaluation awaiting the auditor's judgement, and the completed audit shows an intact approval trail and the export buttons. All content in it is fixed demo data, not language-model output.

---

## Why this exists

An IT audit engagement has a shape: plan the risks and controls, test them against evidence, report the results, and have a supervisor review each step before the next one starts. That shape exists because none of preparer, evidence or model is trusted unsupervised, and the same reason applies whether the preparer is a staff auditor or a language model. This project drafts the planning, fieldwork and reporting work with LLM agents while keeping that structure: a human still approves, returns or overrides every phase, and evidence still has to trace back to something read from the actual environment, not just asserted. It exists to test whether that structure is enough to make LLM-drafted audit work reviewable rather than to replace the reviewer.

---

## Try it in 2 minutes (no API keys)

`DEMO_MODE=1` makes the API replace the agent crews with fixed, clearly labeled demo artifacts. No language model or AWS account is called. The state machine, QA bookkeeping, human gates, approval trail and exports all run for real, and the UI shows a DEMO MODE badge.

**With Docker Compose**

```bash
git clone https://github.com/tvobrachini/grc-audit-swarm
cd grc-audit-swarm
cp .env.example .env
# In .env, set:
#   API_AUTH_TOKEN=<any long random string>
#   DEMO_MODE=1
docker compose up --build
```

Open http://localhost:3000. Compose binds both ports to `127.0.0.1` only. Sessions and evidence persist in the `app-data` Docker volume; `docker compose down -v` deletes them. nginx adds the API token to `/api` requests on the server side, so the browser never holds it.

**Without Docker (local development only)**

```bash
uv sync
# Terminal 1: the API
API_AUTH_TOKEN=dev-token DEMO_MODE=1 PYTHONPATH=src uv run uvicorn api.main:app --port 8000

# Terminal 2: the React dev server (proxies /api to port 8000)
cd frontend && npm ci && VITE_API_AUTH_TOKEN=dev-token npm run dev
```

Open http://localhost:5173. The dev server adds the token to the `/api` requests it proxies, so the live agent-activity feed works here too.

Optional demo settings: `DEMO_QA_REJECT_PHASE=1|2|3` makes the demo QA reviewer reject that phase until a person retries it, so the retry and override paths can be tried. `DEMO_STEP_DELAY` sets the pause between demo steps in seconds (default 0.4, capped at 5).

To run a real audit, set one LLM provider (see [Configuration](docs/CONFIGURATION.md); with several set, name one in `LLM_PROVIDER`) and, for live evidence, AWS credentials with the read-only policy in [Security and data handling](docs/SECURITY-AND-DATA.md). Leave `DEMO_MODE` unset. Evidence from a real AWS account goes to a model only if you set `ALLOW_CLIENT_EVIDENCE_TO_LLM=1`; without it, Fieldwork stops before AWS is read (see [Client evidence and models](docs/SECURITY-AND-DATA.md#client-evidence-and-models)).

### Try with the local AWS emulator (no AWS account)

To run real LLM agents against a local [moto](https://github.com/getmoto/moto) AWS emulator instead of a live AWS account, layer `docker-compose.emulator.yml` on top of the base Compose file and seed the emulator with planted misconfigurations:

```bash
docker compose -f docker-compose.yml -f docker-compose.emulator.yml up --build
# In another terminal, seed the emulator (defaults to http://127.0.0.1:5000, --profile misconfigured):
uv run python scripts/seed_aws_emulator.py
# Or seed a clean baseline:
uv run python scripts/seed_aws_emulator.py --profile hardened
```

The emulator overlay points the API container at `AWS_ENDPOINT_URL=http://moto:5000` with dummy credentials, so no real AWS account is touched and `ALLOW_CLIENT_EVIDENCE_TO_LLM` is not needed.

---

## What it does

Three phase pipelines run in sequence over a direct `httpx` structured LLM gateway (`src/swarm/llm_gateway.py`, no `crewai` or `litellm`). **Planning** drafts a Risk and Control Matrix (RACM), **Fieldwork** tests those controls against read-only AWS evidence and writes working papers, and **Reporting** writes the draft report and deficiency evaluation.

Each phase runs deterministic Python audit-methodology linters (`D1`–`D4` and `D6`–`D14` in `src/swarm/linters.py`; rule `D5`, the Gate 2 to Phase 3 handoff, is enforced in `src/swarm/audit_flow.py`), distortion-trap and anti-slop checks, and a fail-closed QA reviewer (optionally on a disjoint model family via `QA_LLM_MODEL` and `ENFORCE_DISJOINT_QA_FAMILY`) with one automatic retry carrying its rejection reason. Missing, duplicated or unmatched controls and deficiencies always block a gate; the remaining linter rules advise unless `AUDIT_STRICT_LINTER=1`.

Optional library primitives for System-1 `Jev`/`Kev` logprob scoring (`src/swarm/decision_engine.py`), deterministic HMAC-SHA256 audit sampling (`src/swarm/sampling.py`), and Panel-of-LLM (`PoLL`) jury aggregation (`src/swarm/model_routing.py`) are also included for custom or research workflows and do not run unconditionally on every default phase.

Each phase stops at a **human gate**, where a named reviewer can **approve** (starts the next phase), **return for rework** with required notes (at Gate 3 also back to fieldwork, after which Gate 2 must be approved again), or **approve despite a QA rejection** with a written override reason. The preparer of an audit cannot approve, return or override its own gates, and the Gate 3 approver must differ from the Gate 2 approver (segregation of duties, by declared name, or by per-reviewer token if configured; see [Limitations](docs/LIMITATIONS.md)). A sole practitioner can explicitly opt in to **self-review mode** at audit creation with a written reason; it cannot be changed later, review actions taken by the preparer (approvals, overrides, returns, and reviewer decisions) are marked `self_reviewed` in the trail, and exports carry an IIA 15.1 disclosure or self-review metadata with the reason ([ADR-015](DECISIONS.md)).

At Gates 2 and 3 the reviewer records their own decisions beside the AI draft (sign-off or challenge per finding, a scope limitation for key controls not tested or tested for design or operation only, a classification and five-part write-up per deficiency, management's response, an engagement conclusion, and post-issuance **remediation verification** per IIA GIAS Standard 15.2); the gate will not open until the required ones exist, and exports show the reviewer's **conclusion of record** next to the AI draft where they differ ([ADR-011](DECISIONS.md), [ADR-013](DECISIONS.md)).

Live read-only AWS collection covers 9 checks: IAM password policy, IAM user MFA, IAM root account summary, IAM access key age/rotation, S3 Block Public Access, CloudTrail multi-region trails, KMS CMK rotation, GuardDuty detectors, and IAM Access Analyzer (wired in both `src/swarm/tools/aws_tools.py` and `src/swarm/mcp_server.py`). Fieldwork can also import Prowler JSON exports and AWS Security Hub findings as point-in-time evidence ([docs/INTEGRATIONS.md](docs/INTEGRATIONS.md)).

Every finding's quoted evidence is checked in code, not by a model, against a redacted evidence vault, and shown in the UI as verified or not. Every gate action is appended to a hash-chained approval trail, along with which model family, prompt fingerprint, deterministic linter outcome, and run produced the artifact under review. Exports include a schema-validated **OSCAL 1.2.1 Assessment Results** document (including `local-definitions.objectives-and-methods` and deterministic drift evaluation) alongside RACM/working-papers spreadsheets (with a `"RACM Crosswalk"` worksheet) and the Markdown report.

Full phase/agent breakdown, the state-machine diagram, generation provenance and the OSCAL export details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## Evaluation and results

There are two layers, evaluated separately. The **evidence layer** (`tests/eval/`, runs in CI) plants known misconfigurations in a simulated AWS account (moto) and checks the deterministic AWS-reading tools against them. This part is measured and passes today. The **LLM layer** (`evals/`) runs 13 scenarios through the real pipeline against your own LLM provider and scores the agents' conclusions against a versioned answer key on false-pass rate, false-fail rate, citation faithfulness, deficiency-classification agreement and more.

**No real-model results are published yet.** The answer key, an AI-assisted draft, was reviewed and signed off by the owner, and the runner prints its review status at the top of every report. Metric definitions, all 13 scenarios, cost and the harness's own limitations: [docs/EVALUATION.md](docs/EVALUATION.md).

---

## Screenshots

All are from a `DEMO_MODE=1` run. The findings and report text are fixed demo content, not language-model output, and no AWS account was examined.

<table>
<tr>
<td width="50%">

![Gate 1: the RACM awaiting planning approval, with the frameworks referenced in the sidebar](docs/screenshots/gate-1-planning-review-racm.png)

Gate 1: the RACM drafted by planning, waiting for a human to approve it before fieldwork starts.

</td>
<td width="50%">

![Gate 2: the findings board, with a per-finding evidence-vault verification badge](docs/screenshots/gate-2-findings-board-vault-verification.png)

Gate 2: findings from fieldwork, each with a badge showing whether its quoted evidence verifies against the evidence vault.

</td>
</tr>
<tr>
<td width="50%">

![Gate 3: the draft report awaiting final approval](docs/screenshots/gate-3-report-review.png)

Gate 3: the draft report, awaiting the final approval before issuance.

</td>
<td width="50%">

![The completed audit, its full approval trail, and the export buttons](docs/screenshots/completed-approval-trail-and-exports.png)

Completed audit: the full approval trail and the export buttons for the RACM, working papers, report and OSCAL results.

</td>
</tr>
</table>

More screenshots (QA rejection / retry / override, control attributes, return-for-rework) and the sample RACM, working papers, report and OSCAL exports they came from: [docs/sample-run/](docs/sample-run/).

---

## Limitations

- **Decision support only.** The output is a draft for a qualified auditor, not an audit opinion, and does not replace engagement supervision.
- **Not benchmarked yet.** No measured accuracy, precision, time-saving or cost figures exist for the LLM layer; the harness is built and the answer key is signed off, but no real-model run has been published.
- **QA is another LLM,** run at temperature 0, where the model accepts one, to reduce (not remove) variance. A QA approval does not show the output is correct.
- **Reviewer identity is self-declared by default,** compared as typed names against one shared API token. Optional per-reviewer tokens (`REVIEWER_TOKENS_FILE`) tie each action to an issued token instead; that is not SSO and has no MFA. See [Security and data handling](docs/SECURITY-AND-DATA.md#per-reviewer-tokens).
- **The approval trail is tamper-evident, not tamper-proof.** Its hash chain detects edits and reordering; detecting entries cut from the end depends on where you keep a separate anchor file, which this repository does not configure for you.
- **AWS evidence coverage is focused on core cloud security and ITGCs:** IAM password policy, IAM user MFA, IAM root account summary, IAM access key age/rotation, S3 Block Public Access, CloudTrail multi-region trails, KMS CMK rotation, GuardDuty detectors, and IAM Access Analyzer, plus imported Prowler and AWS Security Hub findings.

Full list, including OSCAL's remaining limits and generation-provenance caveats: [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

---

## Links

- [CASE_STUDY.md](CASE_STUDY.md): the audit reasoning behind the design
- [DECISIONS.md](DECISIONS.md): architecture decision records
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): phases, agents, gates, provenance, OSCAL export, project structure, testing and CI
- [docs/SECURITY-AND-DATA.md](docs/SECURITY-AND-DATA.md): IAM policy, redaction, vault crypto, token handling, trail-anchor placement
- [docs/CONFIGURATION.md](docs/CONFIGURATION.md): every environment variable
- [docs/EVALUATION.md](docs/EVALUATION.md): evaluation methodology, scenarios and metrics
- [docs/LIMITATIONS.md](docs/LIMITATIONS.md): the full list
- [CHANGELOG.md](CHANGELOG.md)

## License and attribution

Developed by **Tiago Brachini**. The code in this repository is released under the [MIT License](LICENSE).

Control IDs refer to the Secure Controls Framework (SCF), © SCF Council, licensed under CC BY-ND 4.0. Prompts may reference SCF control IDs alongside other frameworks. This repository does not include or redistribute SCF data files (they are git-ignored), and the MIT License does not cover SCF content. Other frameworks referenced here (CIS Benchmarks, NIST SP 800-53, PCI-DSS) belong to their respective owners.
