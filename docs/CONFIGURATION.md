# Configuration

Set these in `.env` or in the environment. Compose and `run_monitor.py` read `.env`; a bare `uvicorn` run does not, so export the variables there.

## LLM provider

`LLM_PROVIDER` names the provider of the drafting agents (`src/swarm/llm_factory.py`). It can stay unset while only one provider in this table is configured. With several and no `LLM_PROVIDER`, the phase stops with an error that lists what was found. It also stops when none is configured, or when the named one is not. `DEMO_MODE` needs no provider.

| `LLM_PROVIDER` | Variable that configures it | Model used |
|---|---|---|
| `ollama` | `OLLAMA_MODEL` (plus optional `OLLAMA_BASE_URL`, default `http://localhost:11434`) | the local Ollama model you name |
| `nvidia_nim` | `NVIDIA_API_KEY` (plus optional `NVIDIA_BASE_URL`) | `meta/llama-3.3-70b-instruct` |
| `openrouter` | `OPENROUTER_API_KEY` | `meta-llama/llama-3.1-8b-instruct`, or `OPENROUTER_MODEL` if set |
| `gemini` | `GEMINI_API_KEY` | `gemini-3.8-flash`, or `GEMINI_MODEL` if set |
| `openai` | `OPENAI_API_KEY` | `gpt-4o-mini` |
| `groq` | `GROQ_API_KEY` | `llama-3.3-70b-versatile` |

A key that only the QA model uses counts as well: with `GEMINI_API_KEY` for drafting and `QA_LLM_MODEL=openai/...` on `OPENAI_API_KEY`, set `LLM_PROVIDER=gemini` or pass the QA key as `QA_LLM_API_KEY`. `ANTHROPIC_API_KEY` does not count, because Anthropic is available for QA only.

Gemini model names are retired regularly; set `GEMINI_MODEL` if the default stops working.

Requests to OpenRouter are sent with `max_tokens` set to 8192. Without a cap, OpenRouter reserves credit for the model's full context window and refuses the call with HTTP 402 when the balance is low. Anthropic requests carry a cap of 20000, because its API requires one and counts the model's thinking toward it; other providers get no `max_tokens`. If a model reaches its token limit or context window, the phase stops with an error that says the reply was cut off; the partial reply is not used. It also stops with an error if a Claude model refuses to answer.

Claude models and OpenAI reasoning models (`gpt-5` and later, the o-series) are called without a `temperature`, also through OpenRouter, because they reject or advise against it. The call receipt and the generation record then hold no temperature.

The Gemini model and a model set with `QA_LLM_MODEL` have 600 seconds to answer, because replies are not streamed and a reasoning model thinks first. Other calls have 120 seconds. When the time runs out, the phase stops with an error that names the model and the limit.

A call is tried up to three times when the connection fails or the provider answers HTTP 408, 429, 500, 502, 503, 504 or 529. The waits are 1 and 2 seconds, or the number of seconds in the provider's `Retry-After` header, up to 30. Other HTTP errors are not retried. Neither are read timeouts and connections lost mid-response, because the provider may already have billed the call. The retry values are fixed in `src/swarm/llm_gateway.py`, the 600 seconds in `src/swarm/llm_factory.py`. The error shown for an HTTP error holds the provider's own message, without the API key or any URL.

## Client evidence

| Variable | Purpose |
|---|---|
| `ALLOW_CLIENT_EVIDENCE_TO_LLM` | `1` (or `true`, `yes`, `on`) lets evidence from a real AWS account or a scanner file (`PROWLER_FINDINGS_PATH`, Security Hub) go to the drafting model and the QA model, local models included. Unset or any other value: Fieldwork stops before the evidence is read, and Reporting on such evidence stops too. Demo mode, the AWS emulator and the evaluation harness do not need it. See [Client evidence and models](SECURITY-AND-DATA.md#client-evidence-and-models). |

## QA reviewer model (optional)

| Variable | Purpose |
|---|---|
| `QA_LLM_MODEL` | Optional `provider/model` string (for example `openai/gpt-4o-mini`) for the QA reviewer agents. The provider is one of `openai`, `anthropic`, `gemini`, `nvidia_nim`, `openrouter`, `ollama` or `groq`; a value without one stops the phase with an error, because its key would otherwise be sent to OpenAI. For another OpenAI-compatible endpoint, use `openai/<model>` with `QA_LLM_BASE_URL`. Unset: QA uses the same provider as the other agents. |
| `QA_LLM_API_KEY`, `QA_LLM_BASE_URL` | Optional key and endpoint passed only to the QA model's client. |
| `ENFORCE_DISJOINT_QA_FAMILY` | `1` (or `true`, `yes`) stops the phase with an error when `QA_LLM_MODEL` is unset, because QA would then run on the drafting model, or when it names a model of the same family as the drafting model (`src/swarm/llm_factory.py`). The family is read from the model's name, whichever server runs it: `openai/qwen3` is Qwen, `ollama/gemma3` is Google. A maker's prefix, such as `mistralai/` in `openrouter/mistralai/<model>`, counts only when the name says nothing, and a leading `openai/` does not count, because any OpenAI-compatible server is addressed that way. The same model name is always refused, whatever its provider or tag. If either family is not recognised, two different models are accepted, but the run is not recorded as cross-family. |
| `AUDIT_ENFORCE_CROSS_FAMILY` | `1` stops the phase in `ERROR_PHASE_n` when the drafting model and the QA model are in the same family, read the same way (`src/swarm/provenance.py`). Unset: the same-family case is recorded in the provenance record but not blocked. |

## System-1 decision engine (optional)

These variables select the scorer behind the optional `Jev`/`Kev` library primitives in `src/swarm/decision_engine.py`. The default phases do not call it. `get_decision_engine()` picks the first one that is configured.

| Variable | Purpose |
|---|---|
| `TYPESAFE_API_KEY` | Selects the `JevDecisionEngine` (TypeSafe AI `jev-latest`). It uses the `typesafe` SDK when that package is installed. |
| `KEV_API_URL` | Endpoint for the `KevDecisionEngine`. Used when `TYPESAFE_API_KEY` is unset. |

If neither variable is set, the engine falls back to a local heuristic scorer.

## Other settings

| Variable | Purpose |
|---|---|
| `API_AUTH_TOKEN` | Shared bearer token for all `/api/*` routes. Required. |
| `VITE_API_AUTH_TOKEN` | Dev only: lets `npm run dev` send the token. It is built into the JS bundle, so never set it for a Compose or production build. |
| `REVIEWER_TOKENS_FILE` | Path to the per-reviewer tokens file (names and SHA-256 digests of their tokens; see below). When set, audit creation and every reviewer action need the person's token in the `X-Reviewer-Token` header, and their name is recorded as authenticated. Required when `REVIEWER_TOKENS_MANDATORY=1` or `ENVIRONMENT` is production/staging. Unset in dev/demo: names are declared, as typed. |
| `REVIEWER_TOKENS_MANDATORY` | `1` (or `true`, `yes`, `on`) makes the API require `REVIEWER_TOKENS_FILE` and personal tokens for all reviewer actions. Automatically enforced when `ENVIRONMENT` is production or staging (unless `DEMO_MODE=1`). |
| `CORS_ALLOWED_ORIGINS` | Comma-separated origin allow-list (default `http://localhost:5173`; `*` is ignored). Used for CORS and for the cross-site write check: a POST/PUT/PATCH/DELETE whose `Origin` is not on this list (or the API's own host) is refused with 403 `origin_not_allowed`. Add the UI's origin here if it is served from another host. |
| `DEMO_MODE` | `1` (or `true`, `yes`, `on`) replaces the crews with fixed demo artifacts. |
| `DEMO_QA_REJECT_PHASE` | `1`, `2` or `3`: in demo mode, QA rejects that phase until a person retries it. |
| `DEMO_STEP_DELAY` | Seconds between demo steps (default 0.4, range 0 to 5). |
| `ENVIRONMENT` | `production`/`prod`/`staging`/`stage` make the API refuse to start with `DEMO_MODE` on. |
| `VAULT_ENCRYPTION_KEY` | Base64-encoded 32-byte key. Turns on Fernet encryption and keyed digests in the vault. |
| `EVIDENCE_VAULT_PATH` | Vault directory (default `evidence_vault/` at the repo root; Compose uses `/app/data/evidence_vault` in the `app-data` volume). |
| `SESSIONS_PATH` | Session file (default `data/audit_sessions.json`). |
| `TRAIL_ANCHORS_PATH` | Approval-trail anchor file: entry count and last hash per audit (default `trail_anchors.json` next to the sessions file). It only adds protection if it is stored where someone who can edit the sessions file cannot edit it — see [Security and data handling](SECURITY-AND-DATA.md#approval-trail-hash-chain-and-anchor-file). |
| `PHASE_EXECUTOR_MAX_WORKERS` | Worker threads for phase jobs in the API (default 10). |
| `AUDIT_STRICT_LINTER` | Set to `1` to fail closed on deterministic audit-methodology linter errors (`src/swarm/audit_flow.py`), treating them as QA rejections that trigger a retry. |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_DEFAULT_REGION` | Standard boto3 credentials for live evidence collection. Any boto3 credential source works. `run_monitor.py`'s environment check also accepts `AWS_REGION` in place of `AWS_DEFAULT_REGION`. |
| `AWS_ENDPOINT_URL` | Optional standard boto3 endpoint override for pointing AWS evidence collectors at a local emulator such as Moto (`docker-compose.emulator.yml`, `http://127.0.0.1:5000`) or LocalStack. An emulator is recognised only on a loopback address or a host name without a dot (which must be your own emulator), with its default account ID and the same endpoint for every service; otherwise its evidence needs `ALLOW_CLIENT_EVIDENCE_TO_LLM`. |
| `PROWLER_FINDINGS_PATH` | Optional local file path to a Prowler JSON export (OCSF or legacy) read by the Fieldwork Prowler evidence tool (`src/swarm/tools/findings_tools.py`). |
| `SECURITYHUB_PRODUCT_NAME`, `SECURITYHUB_GENERATOR_ID`, `SECURITYHUB_COMPLIANCE_STATUS`, `SECURITYHUB_MAX_FINDINGS` | Optional filters and result cap (default `1000`) for the live AWS Security Hub findings tool (`src/swarm/tools/findings_tools.py`). |

Generate a vault key:

```bash
python -c "import os, base64; print(base64.urlsafe_b64encode(os.urandom(32)).decode())"
```

Issue a per-reviewer token (the token is printed once; the file stores only its digest):

```bash
export REVIEWER_TOKENS_FILE=data/reviewer_tokens.json
PYTHONPATH=src uv run python -m api.reviewer_tokens add "Ivan In-Charge"
PYTHONPATH=src uv run python -m api.reviewer_tokens add --replace "Ivan In-Charge"   # rotate
PYTHONPATH=src uv run python -m api.reviewer_tokens remove "Ivan In-Charge"          # revoke
PYTHONPATH=src uv run python -m api.reviewer_tokens list                             # names only
```

In Compose, keep the file on the `app-data` volume, set `REVIEWER_TOKENS_FILE` for the API service, and run the same commands with `docker compose exec api python -m api.reviewer_tokens …`. Everyone who creates or reviews audits needs a token, preparers included. The file is re-read when it changes, so no restart is needed. If the variable is set but the file is missing or malformed, reviewer actions return 503 rather than falling back to declared names. See [Security and data handling](SECURITY-AND-DATA.md#per-reviewer-tokens) for what this does and does not protect against.

If you enabled encryption before keyed digests were introduced, re-seal older encrypted records. The command exits non-zero if any record fails its integrity check, and it never re-seals a record whose payload no longer matches its stored hash.

```bash
PYTHONPATH=src uv run python -m swarm.evidence migrate-digests
```
