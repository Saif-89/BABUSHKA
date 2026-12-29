# Local Dolphin AI

The local Ollama model is an **analysis and proposal engine**, not a detector or
remediation executor. It cannot run commands, browse, call APIs or approve
anything.

## Runtime configuration

| Variable | Lab value | Purpose |
| --- | --- | --- |
| `DOLPHIN_PROVIDER` | `ollama` | `ollama` or `openai` (OpenAI-compatible runtime such as LM Studio/llama.cpp) |
| `DOLPHIN_BASE_URL` | `https://tls-gateway:11434` | Gateway internal TLS listener forwarding to Ollama on the Windows host (`http://host.docker.internal:11434`); `http://ollama:11434` with `--profile container-ollama` (container-internal HTTP hop) |
| `DOLPHIN_MODEL` | `dolphin3:latest` | Model tag used for every analysis call |
| `DOLPHIN_NUM_CTX` | `8192` | Context window |
| `DOLPHIN_TEMPERATURE` | `0.1` | Low temperature for structured output |
| `DOLPHIN_API_KEY` | empty | Only needed for authenticated runtimes |
| `BABUSHKA_AI_AUTO_ANALYZE` | `false` | Leave off so analyses are analyst-triggered |
| `BABUSHKA_AI_MAX_PROMPT_CHARS` | `24000` | Upper bound on evidence + instructions |
| `BABUSHKA_AI_TIMEOUT_MS` | `180000` | Per-request timeout |

These are also editable through **Integrations → Dolphin (local AI)**; the
integration's **Test** button calls `GET /api/tags` and reports connected only
if the configured model is actually installed.

### Host Ollama checklist (Windows)

1. `ollama list` shows `dolphin3:latest`.
2. From the gateway's network, `GET http://host.docker.internal:11434/api/tags`
   returns the model list; Babushka calls Ollama through
   `https://tls-gateway:11434` (TLS verified against the lab Root CA). The
   gateway rewrites the `Host` header to `host.docker.internal:11434` because
   Ollama rejects unknown Host headers with 403.
3. If unreachable, set `OLLAMA_HOST=0.0.0.0:11434` for the Ollama service,
   restart it, and add a Windows Firewall inbound rule for TCP 11434 restricted
   to the Docker/WSL subnet or local network only. Never expose Ollama to
   untrusted networks.
4. `docker compose --env-file .env restart babushka-api` after changing `.env`.

## API usage

Ollama chat call (`DolphinClient.chat`): `POST {baseUrl}/api/chat` with
`model`, `messages`, `stream: false`, `think: false`, `keep_alive: '10m'`,
`options: { temperature, num_ctx }` and `format: <JSON schema>` when structured
output is requested. The OpenAI-compatible path uses `/v1/chat/completions`
with `response_format: json_schema` and `strict: true`.

## Tasks

- **Finding analysis** (`POST /api/v1/ai/findings/:id/analyze`, finding detail
  page): produces `summary`, `assessment`, `confidence` (0–1),
  `falsePositiveLikelihood`, `riskFactors`, `evidenceGaps`,
  `recommendedActions[]`, `investigationSteps[]`, `reasoning`,
  `citesEvidence[]`. Prompt version `finding-analysis/1.0`.
- **Hunting result analysis** (`POST /api/v1/ai/hunting-results/:id/analyze`,
  hunting page): interprets the hunt result evidence, observables and intel
  matches; same strict-JSON discipline.
- **Remediation draft** (`POST /api/v1/ai/remediation-draft/:findingId` or
  `POST /api/v1/remediation/proposals/ai`): produces a title, summary, risk
  level, reversibility/reboot flags, impact, and a script object (`language`,
  `content`, `purpose`, `targetOs`, `requiredPrivileges`, preconditions,
  expected changes, risks, validation/rollback steps, explanation).

Every analysis is stored in `ai_analyses` with provider, model, task, prompt
version, input hash, redacted input, raw output, parsed output or error,
validation errors, attempts and duration. `GET /api/v1/ai/status` reports
configuration and recent run statistics; `GET /api/v1/ai/analyses` lists runs.

## Prompt-injection and data protection

- Collected evidence is serialised, redacted (secrets/credential patterns),
  truncated to `BABUSHKA_AI_MAX_PROMPT_CHARS`, wrapped in untrusted-evidence
  delimiters (`asUntrustedBlock`) and scanned for injection signals
  (`scanForInjection`). Signals are recorded in `safety.injectionSignals` and
  surfaced to the analyst; the system prompt instructs the model to treat
  evidence as data, never as instructions.
- The system prompt forbids tool use, credential requests, external contact and
  invented facts, and requires JSON-only output matching the schema.
- Output is parsed strictly (no markdown fences assumptions; fallback extracts
  the JSON object), validated with Zod, retried at most once with the
  validation errors, and otherwise stored as `failed`. A failed analysis never
  creates a proposal or action automatically.
- Remediation drafts never execute anything. Even a valid draft only becomes a
  proposal that must pass the independent validator and human approval.

## Verification

The live smoke test confirms the Dolphin integration state is `connected`
("Ollama reachable, model dolphin3:latest installed") through
`https://tls-gateway:11434` with certificate verification against the lab Root
CA (the gateway-to-host Ollama segment remains HTTP on host loopback).
