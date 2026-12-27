# Integrations: importing existing security-tool findings

Fieldwork's Evidence Collector does not only run its own boto3 reads
(password policy, IAM users' MFA, S3 public access — see
[Architecture](ARCHITECTURE.md)). It can also import findings that scanning
tools an audit client already runs have produced: **Prowler** and **AWS
Security Hub**. Both are read-only, both go through the same evidence vault
as every other tool (account-ID redaction, an integrity digest, exact-quote
verification), and both are additive — nothing here changes how the
existing AWS tools work.

## What each import is, and is not, evidence of

A Prowler check or a Security Hub finding records what that tool observed at
one point in time: the moment the scan ran, or the moment
`securityhub:GetFindings` was called. That is **test-of-design and
implementation evidence** — it shows a control was (or was not) configured
correctly when read. It is **not test-of-operating-effectiveness evidence
for a period** by itself: a single `PASS`/`PASSED` does not show the control
held for every day of the engagement's period of reliance, any more than a
single AWS API read does elsewhere in this project. The field auditor's
prompt (`src/swarm/config/fieldwork_tasks.yaml`) already carries this rule
for every evidence tool; the two importers below say it again, in the text
itself, so it goes wherever a vault ID and its quote travel.

Severities (Prowler's `severity`, Security Hub's `Severity.Label`) and
pass/fail results are the scanning tool's own classification. They are not
an audit deficiency rating — that classification (control deficiency /
significant deficiency / material weakness, or the risk-rating scale for a
non-ICFR engagement) is made later, by the field auditor and by Reporting's
deficiency evaluation, from the RACM's test steps and expected results, not
from a scanner's own severity label.

## Prowler

**What is read.** A Prowler JSON findings file, from the path in the
`PROWLER_FINDINGS_PATH` environment variable. Nothing here runs Prowler or
shells out to it — it only parses a file the client's own Prowler run (or
CI pipeline) already wrote to disk (or a Docker/EBS volume mounted at that
path). If the variable is not set, the "Import Prowler Findings" tool says
so and registers nothing.

**Formats tested.** Both of Prowler's JSON shapes are a JSON array of
finding records, and the importer tells them apart per record (so a file
that mixes both, or has a few malformed entries, still gets the well-formed
records):

- **OCSF** (Open Cybersecurity Schema Framework) Detection Finding — the
  default `--output json-ocsf` / `-M json-ocsf` format in Prowler 4.x and
  5.x. Fields read: `status_code` (`PASS`/`FAIL`/`MANUAL`, falling back to
  `status`), `severity`, `metadata.event_code` (the check ID, falling back
  to `finding_info.uid`), `finding_info.title`, `status_detail`,
  `resources[0].uid` / `resources[0].region` (further resources are counted,
  not each listed), `metadata.product.version` (Prowler's own version, if
  present), `cloud.account.uid` (only compared with the audit's expected AWS
  account, never written out), and `unmapped.compliance` (a framework →
  requirement-ids mapping, flattened to text).
- **Legacy** `--output json` (Prowler 3.x) — a flat record per check:
  `CheckID`, `CheckTitle`, `Status`, `StatusExtended`, `Severity`, `Region`,
  `ResourceArn`/`ResourceId`, `AccountId` (compared like
  `cloud.account.uid`), and `Compliance` (same framework → requirement
  mapping shape as OCSF's `unmapped.compliance`).

These field names come from Prowler's public OCSF and JSON output
documentation and hand-built sample files (`tests/fixtures/findings/`), not
a captured run of a real Prowler scan — there is no live Prowler instance in
this repository's test or CI environment. If a real export uses field names
that differ from what is read here (a schema revision, a custom OCSF
mapping, a very old or very new Prowler version), the affected records are
skipped and counted in the summary's "unparseable records" list rather than
silently dropped or guessed at; they never cause the whole import to fail.

**Limits.** JSON only, and the extension is checked (`.json`). Up to 10 MB
(`MAX_PROWLER_FILE_BYTES` in `src/swarm/tools/findings_checks.py`); a larger
or empty file is reported as an error, not silently truncated. The registered
summary lists up to 300 individual findings verbatim (grouped and counted
by check ID first); beyond that it says how many more exist rather than
growing without bound — the overall per-status counts always cover every
finding, listed or not. Checks with a FAIL come first, then by severity
(OCSF `fatal` highest), and every FAIL in the file gets its detail line before
any other finding does, so the caps only ever cut lower-priority lines. Up to 1,000 checks
(`MAX_CHECKS`) get a one-line header with counts. If a file has more, a line
above the list says how many checks were cut, how many of them have a FAIL,
and their findings counted by severity and status. Compliance mappings are
listed up to about 2,000 characters per finding, then counted. JSON that
Python refuses to parse (nested too deeply, or an integer of thousands of
digits) is rejected like any other malformed file. Security Hub
findings are ordered the same way (FAILED and higher severity first), with
per-generator counts for any findings past the cap, for up to 1,000 generators
with the same kind of note for the rest.

**Field hygiene.** File and API content is untrusted. Every field taken from
it (titles, check and finding ids, status details, descriptions, resources,
regions, compliance mappings) is collapsed to a single line — all
whitespace, including CR/LF, tab and the Unicode line separators, becomes
one space — with other control characters dropped and titles/ids capped at
240 characters. A crafted field therefore cannot add a separate, quotable
line (for example a forged `[PASS]` finding) to the evidence text.

A quote from one of these summaries must be one or more consecutive **whole
lines** (spaces and line-break style at the ends of a line do not matter); a
part of a line is refused. The importers record this rule in the vault record's
metadata (`quote_rule`). On every line with scanner text, something the importer
wrote comes first: the finding's real status (`[FAIL] severity=…`), or the real
counts for a check or generator (`- [1 FAIL] check <id> (<title>)`). Text inside
a field therefore cannot be quoted without the real result before it. Compliance
mappings are on their own line, which keeps the finding line short enough to
copy. Square brackets and double quotes inside a field become `(`, `)` and `'`,
and invisible characters are dropped, so that a reader can tell field text from
the summary's own; accented and non-Latin text is kept. A status the scanner
does not define becomes `UNKNOWN`. A field can still contain a false sentence
("this bucket is compliant"), which only the reviewer can judge. The text
handed to agents is also wrapped in `UNTRUSTED SCANNER OUTPUT` markers that
label it as data, not instructions; like the scope-document delimiters,
this reduces prompt-injection risk but does not remove it.

**Where it runs.**

- As an agent tool, "Import Prowler Findings" (`src/swarm/tools/findings_tools.py`),
  available to the Fieldwork Evidence Collector alongside the AWS reads.
- As an API upload, `POST /api/sessions/{id}/imports/prowler`
  (`src/api/routers/imports.py`): multipart-upload a `.json` file for an
  existing session and get back the vault ID and the exact summary text.
  Same size limit and parsing, requires the same `API_AUTH_TOKEN` as every
  other `/api/*` route, and does not touch the session's flow state, RACM or
  working papers — it only writes one evidence-vault record, for a reviewer
  or the Evidence Collector to cite. The uploader is required: send an
  `uploaded_by` form field, or — when `REVIEWER_TOKENS_FILE` is set — your
  `X-Reviewer-Token` (the token's owner is used; a typed name naming someone
  else is refused with 403). It is recorded in the vault record's metadata
  (`parameters.uploaded_by` and `parameters.uploaded_by_identity_source`);
  a blank identity gets 422. For example:
  `curl -H "Authorization: Bearer $API_AUTH_TOKEN" -F uploaded_by="J. Rivera" -F file=@prowler.json http://localhost:8000/api/sessions/<id>/imports/prowler`.
  Through the Compose nginx proxy the request body may be up to 11 MB on
  this route (6 MB elsewhere).

## AWS Security Hub

**What is read.** One read-only call, `securityhub:GetFindings`, paginated,
filtered by default to:

- `RecordState` = `ACTIVE`
- `WorkflowStatus` != `SUPPRESSED`

and optionally narrowed further by three environment variables:
`SECURITYHUB_PRODUCT_NAME`, `SECURITYHUB_GENERATOR_ID`,
`SECURITYHUB_COMPLIANCE_STATUS` (each becomes an `EQUALS` filter).
`SECURITYHUB_MAX_FINDINGS` (default 1000) bounds how many findings are read
across pages; if the account has more matching findings than that, the
summary says the read was truncated instead of reporting a partial count as
complete. The read covers the region the AWS client is configured for, and
the summary's first line names it.

**Fields read (AWS Security Finding Format / ASFF).** `Id`, `Title`,
`Compliance.Status` (`PASSED`/`FAILED`/`WARNING`/`NOT_AVAILABLE`),
`Severity.Label`, `RecordState`, `Workflow.Status` (falling back to the
deprecated `WorkflowState`), `GeneratorId`,
`ProductFields["aws/securityhub/ProductName"]` (falling back to the last
segment of `ProductArn`), `Resources[0].Id` / `Resources[0].Region` (further
resources counted, not each listed), `Description`,
`Compliance.RelatedRequirements`, and `AwsAccountId` (only the number of
distinct accounts is reported; see
[Security and data handling](SECURITY-AND-DATA.md)).

**IAM permission.** `securityhub:GetFindings` only — see the minimal
read-only policy in [Security and data handling](SECURITY-AND-DATA.md). This
tool calls no other Security Hub or Config API, and never calls
`BatchUpdateFindings` or anything else that would change a finding's state
or workflow.

**Where it runs.** As an agent tool, "Get Security Hub Findings"
(`src/swarm/tools/findings_tools.py`), available to the Fieldwork Evidence
Collector. There is no upload/API route for Security Hub — the account
being audited is already reachable via the same credentials the other AWS
tools use.

## Testing notes

- Parsing logic (`src/swarm/tools/findings_checks.py`) is pure Python with
  no AWS or agent-framework dependency, tested directly in
  `tests/test_findings_checks.py` against hand-built fixtures in
  `tests/fixtures/findings/`: an OCSF sample and a legacy Prowler sample
  (each with PASS/FAIL/MANUAL, multiple regions, AWS account IDs to redact,
  and a deliberately malformed record), and an ASFF sample (a FAILED and a
  PASSED finding, plus a malformed record with no `Id`).
- The agent tool wrappers (`tests/test_findings_tools.py`) exercise vault
  registration, redaction, and env-var wiring, and use
  `botocore.stub.Stubber` for Security Hub rather than moto: moto's
  Security Hub support does not cover `GetFindings` pagination in the
  version this project pins, while `Stubber` lets every filter, page and
  error case be asserted exactly (the same approach
  `tests/test_aws_tools.py` already uses for the S3/IAM tools).
- The upload route is tested end-to-end in `tests/test_api_imports.py`
  (auth, unknown session, oversized/malformed/non-UTF-8 uploads, and the
  declared-Content-Length rejection in `src/api/main.py`'s upload-size
  middleware).

## What this does not do

- It does not run Prowler, install it, or manage Security Hub's own
  configuration (enabling standards, ingesting other integrations' findings
  into it, etc.) — both are read-only consumers of output the client's own
  tooling already produces.
- It does not deduplicate a finding that shows up from both an AWS tool
  read and a Prowler/Security Hub import for the same control; each import
  is registered as its own vault record, and it is the field auditor's job
  (per the fieldwork prompts) to decide which evidence best supports which
  control's test steps.
- It does not classify severity or decide test-of-operating-effectiveness
  for you — see "What each import is, and is not, evidence of" above.
