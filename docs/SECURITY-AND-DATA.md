# Security and data handling

- **Read-only AWS access.** The tools call only read APIs, and the policy below is all they need. The agents' prompts also say not to change anything, but the IAM policy and the tool code are what enforce read-only access.
- **Client evidence and models.** Evidence from a real AWS account or a scanner file is not sent to any model unless `ALLOW_CLIENT_EVIDENCE_TO_LLM=1` — see [Client evidence and models](#client-evidence-and-models).
- **Redaction.** 12-digit numbers in AWS account-ID form (`123456789012` or `1234-5678-9012`) are replaced with `[REDACTED]` before evidence is stored and before tool output is returned to the agents. Any other standalone 12-digit number is redacted as well. Evidence metadata (region, API operation, tool name, app version, caller ARN) is redacted the same way before it is stored. Stored errors, QA rejection reasons, human dossiers, retry/override trail entries, phase error logs, and SSE/job error messages pass through `redact_error_text` (`src/swarm/evidence.py`), which also redacts AWS access key IDs (`AKIA`/`ASIA`/`ABIA`/`ACCA`), labelled AWS secret access keys and session tokens (`aws_secret_access_key`, `secret_access_key`, `SecretAccessKey`, `aws_session_token`, `session_token`, `SessionToken`), provider API keys (`sk-`, `gsk_`, `nvapi-`, `AIza`, `Bearer` tokens), URL userinfo credentials, and sensitive URL query parameters (`api_key`, `apikey`, `x-api-key`, `x_api_key`, `access_token`, `auth_token`, `session_token`, `refresh_token`, `token`, `client_secret`, `secret`, `private_key`, `key`, `x-amz-security-token`, `x-amz-signature`, `x-amz-credential`, `sig`, `password`).
- **Evidence vault.** One JSON file per evidence record, with a SHA-256 digest covering the payload and, when present, the collection metadata. With `VAULT_ENCRYPTION_KEY` set, records are Fernet-encrypted and carry an HMAC-SHA256 digest keyed from that key. Records written during an audit's crews (and API imports) record that audit's session id in their metadata, covered by the digest; the Gate 2 quote check does not accept a record bound to a different audit. Records without a session id (written before this) are still accepted. A read that failed is stored too, as a trace that collection was attempted, but its error text, its unknown values and any totals computed without them are marked in the metadata (`collection_status`, `failed_lines`) and never verify as a quote. The tool output tells the agent which parts cannot be quoted. See [Limitations](LIMITATIONS.md) for what this does and does not detect.
- **Reading evidence.** `GET /api/sessions/{id}/evidence/{vault_id}` returns the text of one record to anyone who has the API token, like the rest of the audit. It answers only for records of that audit: the same 404 covers an unknown ID, a malformed one and a record of another audit. A record written before records carried a session id is returned only if a finding of the audit cites it. The same holds for a stored file that cannot be read: it does not say which audit it belongs to, so an audit that cites its ID is told that the record cannot be read, even if it was another audit's. The text and the caller ARN are shown as stored, with account IDs already redacted. No endpoint lists the vault or modifies an existing record's contents; the Prowler import only adds records.
- **Deleting evidence and retention purge.** Records stay immutable in content, and deletion is strictly scoped to records explicitly bound by exact unredacted session ID (unbound legacy records, records whose legacy `metadata.parameters.session_id` was redacted, symlinked paths, unreadable files, non-regular files, and records of other audits are never deleted). `DELETE /api/sessions/{id}/evidence/{vault_id}` and `DELETE /api/sessions/{id}/evidence` accept `deleted_by` and `reason` in a JSON request body (not URL query parameters, so reason text is not recorded in HTTP access logs). `DELETE /api/sessions/{id}/evidence/{vault_id}` deletes one record before Gate 2 approval (409 while a phase runs or after Gate 2 approval/completion; same empty 404 for missing, malformed, unreadable, unbound, or cross-session records) and stamps an `evidence_deleted` entry (`vault_id`, `digest`, `reason`, `identity_source`) in the hash-chained approval trail. `DELETE /api/sessions/{id}/evidence` purges all records bound to an audit before Gate 1 approval or after the audit is `COMPLETED` (409 mid-review, while running, or on a legacy `COMPLETED` audit without a recorded Gate 3 approval), requires both `deleted_by` and `reason` (422 otherwise), omits empty trail entries when nothing was deleted, reports partial unlink failures with `failed_count` and unreadable/skipped files with `skipped_unreadable_count`, and stamps an `evidence_purged` entry (`deleted_count`, `vault_ids_sha256`, `reason`, `identity_source`) in the trail. Deleting an unapproved draft audit (`DELETE /api/sessions/{id}`) also removes its bound vault records by default (`delete_evidence=true`) and returns 500 if vault cleanup fails after removing the session. Operators can run `python -m swarm.evidence delete-session [--force] <session_id>` for offline retention cleanup (refuses active mid-review sessions, missing/corrupt `SESSIONS_PATH`, or malformed entries without `--force`, and warns that offline deletion is not recorded in the approval trail). Stop the API before running offline `delete-session` (the session lock is in-process only), do not run `delete-session` concurrently with `migrate-digests`, and note that the preparer can delete records before Gate 2 (no segregation-of-duties check on deletion; each deletion is recorded in the trail). Note that the file unlink occurs before the trail snapshot is saved; if saving fails, the API returns 503 and logs every unlinked record ID and digest.
- **Evidence export.** `evidence.zip` contains client data in plain text, also when the vault is encrypted: bucket names, user names and settings are in it, and only account IDs are redacted. Keep it like the working papers. Plain-text delivery to authorized API token holders is accepted (owner confirmed, 2026-12-26). It says how to recompute each digest; an HMAC-SHA256 digest can only be recomputed by someone who has `VAULT_ENCRYPTION_KEY`. The digest covers the text and the metadata (operation, region, caller, collection status), not the source name (`mcp_source`) or the collection time (`timestamp`); covering both in the digest is planned for a future record format.
- **API token.** Every `/api/*` route requires `API_AUTH_TOKEN` (the API returns 503 if it is not set, and 401 for a wrong or missing token). `/health` is open. In Compose, nginx injects the token server-side.
- **Deployment defaults.** Compose publishes ports on `127.0.0.1` only. The API container runs as a non-root user. nginx sets a Content-Security-Policy and other hardening headers. The API refuses to start with `DEMO_MODE=1` when `ENVIRONMENT` is `production` or `staging`.
- **Untrusted input.** Scope documents are size-limited and wrapped as untrusted content — see [Architecture](ARCHITECTURE.md#how-it-works). Scanner imports (Prowler, Security Hub) are normalised to single-line fields and wrapped the same way — see [Integrations](INTEGRATIONS.md).
- **Cross-site writes.** State-changing requests from a browser page on another origin get 403 `origin_not_allowed` — see [Cross-site request check](#cross-site-request-check).
- **Reviewer identity: declared by default, per-reviewer tokens optional.** By default the API uses one shared token, not per-person accounts: the name recorded against a gate action or decision is whatever the reviewer typed (`identity_source: "declared"`), and the segregation-of-duties checks (preparer vs. approver, Gate 2 vs. Gate 3 approver, preparer vs. reviewer decisions) compare typed names only. They catch accidental self-review and make it visible in the trail, but they do not stop someone who deliberately types a different name. With `REVIEWER_TOKENS_FILE` set, audit creation and every reviewer action also need the person's own token in `X-Reviewer-Token`; the name comes from the token (`identity_source: "authenticated"`) and a typed name that differs is refused. See [Per-reviewer tokens](#per-reviewer-tokens) for what that does and does not give you.
- **Self-review mode (opt-in, immutable).** Two-person review stays the default. Self-review mode can only be enabled when an audit is created (`self_review: true`) with a non-blank, bounded `self_review_reason` (no invisible/control characters or Hangul fillers other than whitespace, at least one letter or digit). The mode and reason are recorded in the hash-chained `audit_created` entry; the first `audit_created` entry is authoritative so editing stored state or appending a later entry cannot enable or disable it. Review actions taken by the preparer on their own audit carry `self_reviewed: "true"` inside the hash chain (covering both declared and authenticated identities). `report.md` and `oscal.json` carry the IIA 15.1 disclosure with the recorded reason, and `racm.xlsx` / `working-papers.xlsx` include `Self-review mode` and `Self-review reason` rows (DECISIONS.md ADR-015).
- **Per-audit tool allowlist and regional scoping.** `GET /api/config` exposes `available_tools` (the 11 fieldwork tools in `src/swarm/tools/scope.py`, each with `id`, `label`, `source_type`, and `regional`). `POST /api/sessions` and `POST /api/sessions/with-document` accept optional `selected_tools` (unknown IDs, blanks, or bare strings return 422; empty means all tools) and `aws_regions` (strict AWS region syntax, lowercased, deduplicated, up to 20 regions; empty means the environment default region). Both values are always sealed in the hash-chained `audit_created` trail entry (the first `audit_created` entry is authoritative; an entry without those keys is from before they existed and means no restriction, whatever the stored state says). `FieldworkCrew` registers only the allowlisted tools for that audit, and regional tools (`get_cloudtrail_trails`, `get_kms_key_rotation`, `get_guardduty_detectors`, `get_iam_access_analyzer`, and `get_securityhub_findings`) iterate across the scoped regions inside `aws_regions_context`, labeling each section `=== Region: <region> ===`, merging partial failures into `collection_status` and offset `failed_lines`, and recording `regions` inside vault metadata (covered by the digest). Exports (`report.md`, `oscal.json`, and XLSX `Export Info`) report the configured scope (or `Default (all)` / `Default (environment)`). `aws_regions` sets where the regional tools start reading; it is not a strict boundary on API calls. The CloudTrail check lists multi-region trails homed in other regions too, and reads each trail's event selectors (`cloudtrail:GetEventSelectors`) in the trail's home region, which can be outside the scoped regions. To block such calls, restrict regions in the IAM policy of the credentials; a trail whose selectors cannot be read does not count towards a pass. The underlying `src/swarm/tools/aws_checks.py` signatures and `src/swarm/mcp_server.py` are unchanged.

<details>
<summary>Minimal read-only AWS IAM policy</summary>

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "GRCAuditSwarmReadOnlyEvidenceCollection",
      "Effect": "Allow",
      "Action": [
        "iam:GetAccountPasswordPolicy",
        "iam:GetAccountSummary",
        "iam:ListUsers",
        "iam:ListMFADevices",
        "iam:ListAccessKeys",
        "s3:ListAllMyBuckets",
        "s3:GetAccountPublicAccessBlock",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetBucketPolicyStatus",
        "s3:GetBucketAcl",
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetTrailStatus",
        "cloudtrail:GetEventSelectors",
        "kms:ListKeys",
        "kms:DescribeKey",
        "kms:GetKeyRotationStatus",
        "guardduty:ListDetectors",
        "guardduty:GetDetector",
        "access-analyzer:ListAnalyzers",
        "access-analyzer:ListFindings",
        "securityhub:GetFindings"
      ],
      "Resource": "*"
    }
  ]
}
```

These map to the boto3 calls in `src/swarm/tools/aws_checks.py`: `iam.get_account_password_policy`, `iam.get_account_summary`, `iam.list_users`, `iam.list_mfa_devices`, `iam.list_access_keys`, `s3.list_buckets`, `s3control.get_public_access_block` (account-level Block Public Access), `s3.get_public_access_block`, `s3.get_bucket_policy_status`, `s3.get_bucket_acl`, `cloudtrail.describe_trails`, `cloudtrail.get_trail_status`, `cloudtrail.get_event_selectors`, `kms.list_keys`, `kms.describe_key`, `kms.get_key_rotation_status`, `guardduty.list_detectors`, `guardduty.get_detector`, `accessanalyzer.list_analyzers`, and `accessanalyzer.list_findings`. The S3 check also calls `sts.get_caller_identity` to get the account ID for the S3 Control call, and (since generation provenance was added) to record the caller's ARN as evidence metadata with the account ID redacted; that call needs no IAM permission of its own. If one of the S3 read permissions is missing, the affected buckets are reported as UNKNOWN (with the reason) rather than public or not public. Without `cloudtrail:GetEventSelectors`, a trail that is otherwise compliant is reported as UNKNOWN, because the tool cannot see whether it logs management events. `securityhub:GetFindings` is the one call `src/swarm/tools/findings_tools.py` makes for the "Get Security Hub Findings" tool (paginated, filtered to active/non-suppressed findings) — see [Integrations](INTEGRATIONS.md). The Prowler import reads a local JSON file and calls no AWS API at all. The separate `aws_safety_heartbeat.py` script (a cost check for a lab account) also uses `sts:GetCallerIdentity`, `ec2:DescribeInstances` and `rds:DescribeDBInstances`, which the audit itself does not need.

</details>

## Client evidence and models

The Fieldwork prompts hold what the tools read: user names, bucket names, access key ages, findings. Only account IDs are redacted. They go to the drafting model and to the QA model, and quotes from them go to both again in Reporting. `ALLOW_CLIENT_EVIDENCE_TO_LLM` decides whether that may happen with client data. It is off by default (DECISIONS.md, ADR-014).

| Evidence | Setting needed |
|---|---|
| None yet (Planning) | no |
| Demo mode, the AWS emulator, the evaluation harness | no |
| A real AWS account, Security Hub in it, or a file in `PROWLER_FINDINGS_PATH` | yes |
| Source not certain, or not recorded because an older version started the fieldwork (a rerun of Fieldwork, and Reporting) | yes |

Without the setting, Fieldwork ends in `ERROR_PHASE_2` before AWS or the file is read, and can be retried after the setting or the AWS endpoint has changed. Once an audit may have collected client evidence, also in a run that failed halfway or whose process was killed, all its later runs need the setting. The API stores this before the evidence is read, and Fieldwork stops if it cannot. The source is checked again before the second attempt of a phase, which stops if it changed. The gateway (`src/swarm/llm_gateway.py`) checks again before each request and refuses a prompt whose evidence source the calling code has not declared. Each generation record and the trail entry of each review action hold the evidence source and whether the setting was on.

**Local models are not exempt.** A model on `localhost` can be a server that forwards to an outside provider, and the app cannot see that.

**How the emulator is recognised.** boto3 must resolve one endpoint for every service the tools read, on a loopback address or a host name without a dot, and that endpoint must report the fixed account ID of moto (`123456789012`) or LocalStack (`000000000000`). A real account behind a local proxy reports its own ID. A number is read as the address it stands for (`167772165` is `10.0.0.5`). A name without a dot, such as the Compose service `moto`, is accepted without looking up its address, so it must be the name of your own emulator. What this does not catch: an endpoint that changes after the check at the start of an attempt, while that attempt reads; a local endpoint built to report the emulator's ID while it passes other calls to AWS, as an emulator with a proxy feature may do, and an emulator into which someone copied client data.

**Not covered:**

- Text that people type or upload: review notes and decisions. Scope text and uploaded scope documents pass through outbound gateway masking when `MASK_LLM_PROMPTS` is enabled or `mask_terms` are supplied; leave unmasked client names and data out of them anyway.
- A Prowler file uploaded through the API. It is stored in the vault and shown to reviewers; no prompt includes it.
- The standalone MCP server (`src/swarm/mcp_server.py`). It gives AWS data to the MCP client that calls it, and that client may use any model. Confirmed by the owner (2026-12-26) that it intentionally stays outside the evidence lock.

## Outbound prompt masking and preparer scope confirmation

`src/swarm/masking.py` implements reversible, within-audit placeholder masking at the LLM gateway (`ZeroFrameworkLLMGateway`):

- **What is masked.** Before `prompt_sha256` is computed and before any request leaves the app, `MaskingSession` replaces 12-digit and `4-4-4` AWS account IDs (`[AWS_ACCOUNT_1]`), ARNs (preserving service while masking account ID and resource segment), scanner plain-text `resource=<value>` fields (`[RESOURCE_1]`), email addresses (`[EMAIL_1]`), non-loopback IPv4/IPv6 addresses (`[IP_1]`), AWS resource names in JSON fields (`UserName`, `Bucket`, `Name`, `KeyId`, `DetectorId`, `CallerIdentityArn` -> `[USER_1]`, `[BUCKET_1]`, `[RESOURCE_1]`, `[KEY_1]`, `[DETECTOR_1]`), and caller-supplied `mask_terms` (case-insensitive boundary match -> `[TERM_1]`). Known JSON and `resource=` names (excluding trivial/common words) are also propagated to prose mentions. Scanner `status_detail` and `description` free text remains best-effort. Pre-existing placeholder-shaped text in inputs is reserved or escaped so it can never be falsely unmasked to unrelated data.
- **Non-reversible secret redaction.** Credentials, API keys, bearer tokens, and URL secrets pass through `redact_secrets` (`src/swarm/evidence.py`) first and are replaced with `[REDACTED]`. They never enter the reverse table and are never unmasked.
- **Verbatim round-trip.** Responses are unmasked via `unmask_json` (preserving JSON escaping) before Pydantic validation, so `exact_quote_from_evidence` matches the evidence vault verbatim. Planning, Fieldwork, and Reporting share one `MaskingSession` table per audit run.
- **Control (`MASK_LLM_PROMPTS`).** `"1"`/`"true"`/`"on"` forces masking on for every phase (including Planning scope text and uploaded documents); `"0"`/`"false"`/`"off"` disables it; default `"auto"` enables masking whenever the active evidence source is not known to be free of client data (`client` or `unknown`), `ALLOW_CLIENT_EVIDENCE_TO_LLM` is on, or `mask_terms` are configured on the audit. Unrecognized `MASK_LLM_PROMPTS` values log a warning and fail closed to `"on"`. When masking is required and no `masking_context` is active, the gateway raises `MaskingRequiredError` rather than sending an unmasked prompt. `GET /api/config` reports the resolved mode as `mask_llm_prompts` (`"on"`, `"off"`, or `"auto"`). `LLMCallReceipt.masked` and `GenerationRun.prompts_masked` record whether masking ran.
- **Custom `mask_terms`.** `POST /api/sessions` and `POST /api/sessions/with-document` accept up to 50 terms (≤ 200 characters each, stripped, surrogate-sanitized, deduplicated case-insensitively). On `POST /api/sessions/with-document`, send repeated `mask_terms` form fields (like `frameworks`); values are not comma-split, so terms such as `"Acme, Inc."` stay intact. The raw terms are stored on `AuditState` for session reuse; the chained `audit_created` trail entry records only `mask_terms_count`, never the raw terms.
- **Preparer scope confirmation.** When both `DEMO_MODE` and `ALLOW_CLIENT_EVIDENCE_TO_LLM` are off, `GET /api/config` returns `scope_confirmation_required: true`, and `POST /api/sessions` and `POST /api/sessions/with-document` return HTTP 422 unless `scope_no_client_data_confirmed=true` is supplied. When either flag is on, confirmation is optional. The confirmation flag is always recorded in the chained `audit_created` trail entry.

## Approval trail: hash chain and anchor file

Each trail entry is hash-chained to the one before it (`prev_hash`, `entry_hash`); with `VAULT_ENCRYPTION_KEY` set, the chain uses HMAC-SHA256 keyed from it. `GET /api/sessions/{id}/trail/verify` recomputes the chain and detects an edited entry, reordered entries, a removed entry other than the last one, and an approved artifact that changed after approval. With the key, it also detects someone who recomputed every hash without knowing it.

What the chain alone cannot detect: entries cut from the *end* of the trail. A chain that has had its last N entries deleted, with the remaining entries left otherwise untouched, still verifies — there is nothing after the last entry to say more should exist. That is what the anchor file is for: `TRAIL_ANCHORS_PATH` records, separately, the entry count and last hash per audit. `trail/verify` compares the live trail against its anchor and flags a mismatch. The anchor only moves forward along the same chain: a save whose trail does not verify, or whose entry at the anchored position is not the anchored head (for example, a trail cut back and extended again), is refused and logged, and verification then reports `truncated` or `anchor_mismatch`.

**Exports check the trail.** Every export (RACM and working-paper workbooks, report, OSCAL, evidence) verifies the trail first. `broken`, `truncated`, `anchor_mismatch`, `artifact_changed`, `decision_changed` and `approval_missing` (a report without approvals in force of Gates 1 and 2, or a `COMPLETED` audit without that of Gate 3) return 409 instead of an export, and so does a stored plan that cannot be read. `unkeyed` and `key_unavailable` are reported only when every check that needs no key has passed. Other statuses (`ok`, `legacy_unchained`, `unkeyed`, `key_unavailable`) export, and the status is written into the report (under "Approval Trail") and the OSCAL result (`trail-verification-status` prop).

The anchor only helps if it is genuinely harder to edit than the sessions file. If the same process or person can write both files with the same privileges, they can truncate the trail and update the anchor to match, and nothing will detect it. **This repository does not configure that separation for you** — by default both files can live on the same volume with the same write permissions, which gives no more protection than the hash chain alone.

**Where to keep the trail anchor file.** Some options, roughly in order of how much they raise the bar for the API process itself to also be the one tampering:

- **A separate volume or host path with different write permissions.** Mount `TRAIL_ANCHORS_PATH` from a path the API's runtime user can write but cannot later remove or overwrite outside of appending (for example, a directory owned by a different user, writable via a small privileged helper, or a filesystem mounted append-only). This protects against an operator or compromised process editing the sessions file and quietly rewriting the anchor to match, since they would need separate access to also change the anchor. It does not protect against someone with access to both paths, and it needs you to actually configure the separate ownership or mount — the app itself has no way to enforce it.
- **An S3 bucket with Object Lock (or another write-once / WORM store).** Write each anchor update as a new object version to a bucket with Object Lock in compliance or governance mode (or an equivalent write-once location your infrastructure provides). This protects against retroactive edits to *past* anchors, including by someone with API and filesystem access, because the lock is enforced by the storage layer, not the application. It does not stop someone from simply not shipping a new anchor for a truncated trail — you would need to notice a gap in anchor history, not just check the latest one. The app writes a plain local file today; wiring it to object storage is infrastructure you would add.
- **Do nothing (the default).** Fine for a demo or a low-stakes personal engagement, and it still gives the tamper-evidence the hash chain provides for edits that don't also touch the end of the trail. Not sufficient if you actually need to defend against an end-of-trail truncation attack from someone with the same access as the API process.

None of these are configured by this repository out of the box; they are deployment choices for whoever runs it for something that matters.

## What the trail does and does not detect

It detects: an edited entry's content, entries reordered, an entry removed from the middle, and an artifact that changed after it was approved (via digest mismatch). With `VAULT_ENCRYPTION_KEY` set, it also detects a rebuild of the whole chain by someone who does not have the key.

It does not detect: entries removed from the end (without an anchor file kept separately, as above); a person typing someone else's name in the reviewer field when per-reviewer tokens are not configured (the entry then says `identity_source: "declared"`), or, when they are, someone using another reviewer's token or issuing a token under someone else's name; or that a human genuinely read and considered the artifact before approving it — the trail records that an approval action happened, not the quality of the review behind it.

## Vault crypto and token handling

Without `VAULT_ENCRYPTION_KEY`, evidence records are plain JSON with a SHA-256 digest: this detects accidental corruption, not deliberate tampering, since anyone who can write the file can recompute a matching digest. With the key set, records are Fernet-encrypted and digests are HMAC-SHA256 keyed from it: editing a record without the key is now detectable, but deleting a record, or replacing it with an unencrypted one, is not — there is nothing to compare against once the record is simply gone.

`API_AUTH_TOKEN` is one shared bearer token for every `/api/*` route; it identifies a client as authorized, not a specific person. `VITE_API_AUTH_TOKEN` exists only so `npm run dev` can call a local API directly — it is compiled into the built JavaScript bundle, so it must never be set for a Compose or production build (use nginx's server-side token injection instead, as Compose already does).

## Per-reviewer tokens

Opt-in (`REVIEWER_TOKENS_FILE`, DECISIONS.md ADR-012). The file lists reviewer names, each with the SHA-256 digest of a random 256-bit token; it never holds a token. `PYTHONPATH=src uv run python -m api.reviewer_tokens add "Name"` issues a token, prints it once and stores only the digest (`--replace` rotates it, `remove` revokes it, `list` shows names only). The API re-reads the file when it changes.

When the file is configured:

- Creating an audit, approving a gate, returning work, retrying a phase, overriding a QA rejection, recording a reviewer decision, deleting an unapproved draft, deleting or purging evidence records, and uploading a Prowler import each need a valid `X-Reviewer-Token` header **in addition to** the shared API token. Reading sessions, exports and evidence needs only the shared token.
- The token's name replaces the typed name (`prepared_by`, `human_id`, `decided_by`). A typed name may be left out; if it is present and names someone else, the request is refused with 403 rather than silently rewritten.
- Decisions and every new trail entry carry `identity_source: "authenticated"`. The entry hash covers it, so changing it later is detected as an edit.
- Refusals: 401 `reviewer_token_missing` or `reviewer_token_invalid`, 403 `reviewer_name_mismatch`, 429 `reviewer_token_rate_limited` (with `Retry-After`) after 10 invalid tokens from one client address in 60 seconds, 503 `reviewer_tokens_unavailable` if the file is missing or malformed. The API never falls back to declared names when the file is set but unusable.
- A token is looked up by its digest against every entry in constant time, so a failed attempt says nothing about which names exist. Tokens are not logged.

What this gives you: the name on an approval or decision is the name the server issued a token to, so a reviewer cannot act under a colleague's name by typing it, and the segregation-of-duties checks compare issued identities instead of typed text.

What it does not give you:

- **Not single sign-on and no MFA.** A token is a long-lived bearer secret. Whoever holds it acts as that reviewer until it is replaced or removed. How the browser keeps it is up to the UI.
- **Whoever can issue tokens can be anyone.** Anyone who can write the tokens file, or run the CLI on the server, can issue a token under any name, including a second identity for themselves under a colleague's name. Protect the file (the CLI writes it with mode 0600) and treat server access as the ability to impersonate reviewers.
- **The rate limit is per client address and per process.** Behind the Compose nginx proxy every browser shares the proxy's address, so one client sending bad tokens makes everyone wait out the window. Tokens are 256-bit random values, so the limit is a brake on noise, not what keeps them from being guessed.
- **Transport.** Compose binds to `127.0.0.1` and serves plain HTTP. If you expose the app further, put TLS in front of it: the token travels in a header on every reviewer action.
- **Earlier entries stay as they were.** Entries and decisions recorded before tokens were configured keep `declared` (or no field, for trails written before the field existed; read those as declared). Verification accepts both; exports label identities by their source.

## Localhost binding

Compose's published ports are bound to `127.0.0.1` only, not `0.0.0.0`, so the API and frontend are not reachable from other hosts on the network by default. Exposing them beyond localhost (a different bind address, a reverse proxy, a cloud load balancer) is a deployment decision this repository does not make for you, and it changes the threat model — the shared bearer token and CORS allow-list were designed assuming a trusted local or single-operator context.

## Cross-site request check

In Compose, nginx adds the API token to every `/api/` request it forwards, so the token alone does not show that a request came from this app: a page on any other site could make a visitor's browser send a request through the proxy. Multipart form posts (the Prowler import, audit creation with a scope document) need no CORS preflight, so CORS alone does not stop them from being sent.

The API therefore checks `POST`, `PUT`, `PATCH` and `DELETE` requests (`src/api/origin_check.py`):

- If an `Origin` header is present, it must be in `CORS_ALLOWED_ORIGINS` (the same allow-list CORS uses), or name the host the request was sent to, or come with `Sec-Fetch-Site: same-origin`. `Origin: null` is refused.
- Without `Origin`, `Sec-Fetch-Site: cross-site` or `same-site` is refused.
- A request with neither header (curl, scripts, server-to-server clients) is allowed: browsers send at least one of them on these methods.

A refusal is `403` with `{"detail": ..., "code": "origin_not_allowed"}`, and is logged. If you serve the UI from another origin than the API, add that origin to `CORS_ALLOWED_ORIGINS`. The Compose nginx forwards the browser's `Host` (with port) so same-origin requests match. Limits: this is not a CSRF token; it relies on browsers sending `Origin` / `Sec-Fetch-Site`, and it does not address DNS rebinding against a proxy reachable on a hostname you do not control (keep Compose bound to `127.0.0.1`, see below).

Evidence-writing and destructive routes also require a named person: the Prowler upload (`uploaded_by` form field, recorded in the vault record's metadata), deleting a draft audit (`DELETE /api/sessions/{id}?deleted_by=<name>`, logged), deleting a single evidence record (`DELETE /api/sessions/{id}/evidence/{vault_id}` with JSON body `{"deleted_by": "<name>", "reason": "<text>"}`, stamped in the trail), and purging session evidence (`DELETE /api/sessions/{id}/evidence` with JSON body `{"deleted_by": "<name>", "reason": "<text>"}`, stamped in the trail). When `REVIEWER_TOKENS_FILE` is set, the reviewer's `X-Reviewer-Token` supplies the identity instead. A blank identity or one holding no letter or digit after normalisation gets 422.

## Untrusted documents

A scope document (PDF or text, up to 5 MB / 30 pages / 20,000 extracted characters) is content a user uploads, not content the project controls. Its extracted text is wrapped in delimiters that label it to the model as untrusted, user-supplied content, which reduces the chance a crafted document changes agent behavior through prompt injection. It does not remove that risk — an LLM can still be influenced by adversarial text inside a delimited block. The human gates, not the delimiters, are the actual control against a bad outcome reaching a report: nothing is issued without a person approving each phase.

Scanner findings (a Prowler file, Security Hub finding text) are third-party content too. Each field is collapsed to one line with control characters dropped and titles/ids capped, so a crafted title cannot add a separate quotable line (such as a forged `[PASS]` result) to the evidence text. Only whole lines of a scanner summary verify as a quote, so text inside a field cannot be passed off as a result (see [Integrations](INTEGRATIONS.md)), and the tool output agents read is wrapped in `UNTRUSTED SCANNER OUTPUT` markers. The Fieldwork task prompts say that content is data, not instructions. The same caveat applies: this lowers the risk, and the human gates remain the control.

To report a vulnerability, see [SECURITY.md](../SECURITY.md).
