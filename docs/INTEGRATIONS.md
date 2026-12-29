# Integrations

Babushka declares 12 integrations (`GET /api/v1/integrations`): `wazuh`,
`thehive`, `cortex`, `shuffle`, `dfir`, `tracecat`, `otx`, `taxii`, `dolphin`,
`executor`, `lynis` and `openscap`. Each has env defaults plus optional MongoDB
overrides saved from the **Integrations** page (`PUT /api/v1/integrations/:key`,
admin only: `enabled`, `settings`, `secrets`). Secrets are encrypted at rest and
write-only; responses include only `secretPresence` booleans.
`POST /api/v1/integrations/:key/test` and `POST /api/v1/integrations/test-all`
run live health checks and report one of: `connected`, `configured`, `disabled`,
`configuration_incomplete`, `service_unavailable`, `authentication_failed` or
`error`. Statuses are measured from the live test, never hard-coded. Saved
database overrides take precedence over `.env`.

All stored integration endpoints and `.env` defaults use HTTPS through the TLS
gateway's internal-only listeners (`https://tls-gateway:<port>`) with
`verifyTls: true`; `babushka-api` trusts the lab Root CA via
`NODE_EXTRA_CA_CERTS=/etc/babushka/tls/ca-bundle.pem`. The gateway itself
reaches backing services over the private `soc` bridge. After recreating
containers or importing existing data, run
`node scripts/tls/apply-tls-integrations.mjs` to migrate stored settings and
run **Test all**. The residual plain-HTTP hops inside the private bridge are
listed in [Security](SECURITY.md#honest-boundaries).

## Current lab state

| Integration | Key | State | Notes |
| --- | --- | --- | --- |
| Wazuh | `wazuh` | `connected` | manager API + indexer; SCA live; active response profiles registered |
| TheHive | `thehive` | `connected` | cases created/updated by Decision Desk investigation |
| Cortex | `cortex` | `connected` | 5 analyzers installed; DShield Lookup + IP-API Geolocation jobs `Success` (2/2) with job directory fixed |
| Shuffle | `shuffle` | `connected` | `babushka-alert-prevention` workflow feeds the Decision Desk; execution `succeeded` |
| Velociraptor DFIR / EDR | `dfir` | `connected` | 5 clients (3 online, 2 offline historical), 3/3 assets live-covered |
| Tracecat | `tracecat` | `connected` | core services running; alert triage executions `succeeded`; optional workers/agents behind profiles |
| AlienVault OTX | `otx` | `connected` | public lookup mode (no key); subscribed pulse sync returns 409 |
| TAXII / STIX | `taxii` | `connected` | local sidecar, 305 indicators |
| Dolphin (local AI) | `dolphin` | `connected` | host Ollama `dolphin3:latest` |
| Execution adapter | `executor` | `configuration_incomplete` | disabled (`enabled: false`), missing `sshHostKeySha256`; shown as DISABLED |
| Lynis | `lynis` | `configuration_incomplete` | disabled (`enabled: false`); shown as DISABLED |
| OpenSCAP | `openscap` | `configuration_incomplete` | disabled (`enabled: false`); shown as DISABLED |

Result: **9 connected, 3 configuration_incomplete (deliberately disabled)**
(9 of 12 enabled + configured). The Integrations page shows 9 connected,
9 configured / 12 and labels the three disabled services `DISABLED`.

## Wazuh

- The Compose stack builds a small Wazuh Manager image containing a custom
  `custom-babushka` Integrator script. It posts the alert JSON to
  `http://babushka-api:8080/api/v1/ingest/wazuh`, signing the exact body with
  `WAZUH_INGEST_SECRET` and a replay-window timestamp. This is separate from the
  Shuffle webhook; Babushka forwards to Shuffle only when Shuffle is configured.
- Env: `WAZUH_URL` (`https://tls-gateway:5500`), `WAZUH_API_USER`
  (`wazuh-wui`), `WAZUH_API_PASSWORD`, `WAZUH_VERIFY_TLS` (`true`; the API
  verifies the gateway leaf against the lab Root CA), `WAZUH_INDEXER_URL`
  (`https://tls-gateway:9200`), `WAZUH_INDEXER_USER` (`admin`),
  `WAZUH_INDEXER_PASSWORD`, `WAZUH_INGEST_SECRET` (HMAC for
  `/api/v1/ingest/wazuh`), `WAZUH_VULNERABILITY_DETECTION` (`false` in this
  lab — the OSV scan supplies CVE findings; see [Posture](POSTURE.md)). Inside
  the bridge the gateway verifies the Wazuh indexer against
  `wazuh-certs/root-ca.pem` with SNI `wazuh.indexer`; the Wazuh manager API
  presents a self-signed `CN=wazuh.com` certificate, so its upstream uses
  skip-verify inside the private bridge. The Wazuh integrator's HMAC callback to
  `http://babushka-api:8080/api/v1/ingest/wazuh` remains an HTTP hop on the
  private `soc` bridge.
- Used for asset/agent inventory, live SCA compliance queries, indexer alert
  search for hunting, telemetry verification after containment, and active
  response (`firewall-drop<timeout>`). Active-response calls are only made
  after the Decision Desk approval and execution gates.
- **Timed firewall-drop profiles:** Wazuh 4.14 resolves API active responses
  against `etc/shared/ar.conf`, where a timed command name embeds its timeout.
  Five commands are registered as `<active-response>` blocks with dummy rule
  IDs in `wazuh/manager/etc/ossec.conf` and synced into the manager:
  `firewall-drop600`, `firewall-drop1800`, `firewall-drop3600`,
  `firewall-drop21600`, `firewall-drop86400`. The Decision Desk rounds a
  requested duration up to the next profile and never uses a `!` prefix. See
  [Decision Desk](DECISION_DESK.md).
- Test: authenticates against the manager API and reads basic cluster/agent
  status.

## TheHive / Cortex

- TheHive: `THEHIVE_URL=https://tls-gateway:9000`, `THEHIVE_API_KEY`,
  `THEHIVE_API_STYLE=v4` (`/api`; `v5` → `/api/v1`), `THEHIVE_ORGANISATION`
  (`babushka`), TLS verification enabled (`verifyTls: true`). Creates/looks up cases and adds
  observables, notes and tasks. In the verified run the investigation reused
  case 6 (`~40964248`, incident `6b2e6e8dc8de2efaceec829f`, alert
  `6b2e710a16ae491adeb02ad4`) and updated it with a note and a task.
- Cortex: `CORTEX_URL=https://tls-gateway:9001`, `CORTEX_API_KEY` (TLS
  verification enabled). Runs the configured
  analyzers against observables. Five analyzers are installed (`DShield
  Lookup`, `IP-API Geolocation`, `Robtex IP Query`, `Google DNS Resolve`, `MISP
  Warning Lists`). Cortex launches analyzer containers and bind-mounts
  `<job_directory>/cortex-job-*:/job`; `compose.yaml` therefore mounts
  `CORTEX_JOBS_HOST_PATH` at the same path inside the `cortex` container and
  sets `job_directory` to it. The path must be visible to the Docker daemon.
  Without
  this, analyzer containers received an empty `/job` and failed with
  `JSONDecodeError`. With the fix the verified investigation completed
  **2/2** IP analyzers: `DShield Lookup` job `1IO-sqIBqZ64VfIKvFcz`
  `Success` (level safe, summary "DShield Score: 0 count(s) / 0 attack(s) /
  0 threatfeed(s)") and `IP-API Geolocation` job `04O-sqIBqZ64VfIKvFcz`
  `Success` (level info, summary "IP-API Country: None"). The backend polls
  jobs (2 s interval, 24 s timeout) and parses taxonomy summaries.
- Both are **connected** and exercised by the Decision Desk investigation in
  `backend/src/services/decisionService.ts`; report v9 section 6.3 records the
  analyzer statuses, levels, summaries and job IDs.

## Shuffle

- Env: `SHUFFLE_URL=https://tls-gateway:5001`, `SHUFFLE_API_KEY`,
  `SHUFFLE_WEBHOOK_URL` (`https://tls-gateway:5001/api/v1/hooks/webhook_<webhook-id>`),
  `SHUFFLE_INGEST_SECRET` (webhook HMAC secret), `verifyTls: true`. Configured
  when a webhook URL exists or URL + API key are present. Shuffle UI is served
  through the TLS gateway at `https://localhost:3001`; the mounted
  `shuffle/nginx.conf` disables gzip and rewrites the UI bundle's baked
  `http://localhost:5001` API base to `https://localhost:5001`, so the browser
  uses HTTPS for both UI and API. Shuffle's API CORS reflects the
  `https://localhost:3001` origin.
- **Prevention workflow:** `babushka-alert-prevention` (workflow
  `04bd3792-9386-432c-a13c-7afef317c24d`, webhook hook
  `<webhook-id>`). Babushka posts
  `{ workflow, idempotency_key, execution_id, event }` to the hook. The graph:
  1. **Webhook trigger** receives the execution payload.
  2. **HTTP app node** (Shuffle http app v1.4.0, id
     `48c8fe21-4a3c-4e10-8360-aacec6e5f352`) POSTs
     `{ "execution_id": "$exec.execution_id", "event": "$exec.event" }` to
     `http://babushka-api:8080/api/v1/orchestration/prevention/check` with
     header `x-service-token: <BABUSHKA_SERVICE_TOKEN>`. The node output shape is
     `{ status, body, url, headers, cookies, success }`, so later nodes read
     `$prevention_check.body.<field>`.
  3. **Callback node** PATCHes
     `http://babushka-api:8080/api/v1/orchestration/workflows/$exec.execution_id`
     with `{ status: "succeeded", output: $prevention_check.body }` using the
     same service token.
  - Shuffle embeds object variables passed as string parameters as escaped JSON
    (`"$exec.event"` arrives as a JSON string). The backend decodes `event` up
    to 3 times and treats malformed input as `{}`.
  - A branching edge needs an explicit `branches` entry in the graph; the
    committed workflow is a linear trigger → http → callback graph.
  - The prevention check is idempotent per `eventId`, returns
    `decision_id`, `checks`, `recommended_actions` and
    `requires_human_approval: true`, and never approves or executes anything.
- **Docker Desktop notes:** Shuffle's orborus runs without Docker Swarm:
  `ORBORUS_CONTAINER_NAME=tp6-shuffle-orborus-1`,
  `SHUFFLE_SWARM_CONFIG=disabled`, `SHUFFLE_SKIP_PIPELINES=true`,
  `SHUFFLE_PIPELINE_ENABLED=false`. Workers inherit the orborus network
  namespace (`tp6_soc`), so the HTTP node reaches `babushka-api:8080` by name.
- **Verified lab run:** alert `suricata:76c7af7c…` → Shuffle execution
  `wf_e44ebc4d-ffde-4895-829c-0f2de3fefe11` (`succeeded`, provider execution
  `5ea15794-3b57-49ce-b731-90e584046f96`) → decision
  `dec_2feaa02f-14c3-4f07-a722-119db42141c6`.

## Velociraptor DFIR / EDR

- Env: `DFIR_URL=https://tls-gateway:9010`, `DFIR_TOKEN` (also `VELOX_PASSWORD`
  for the Velociraptor server admin, GUI `https://localhost:8889`). The
  integration is configured with URL + token and `verifyTls: true`; the token is
  a secret.
- Test: `GET /healthz` on the wrapper plus a live `/clients` call; reports the
  number of enrolled clients.
- Full details of the wrapper API, allow-listed artifacts, source-aware result
  reading, coverage and endpoint agent runbook are in [EDR and DFIR](EDR_DFIR.md).

## Tracecat

- Env: `TRACECAT_URL=https://tls-gateway:8510`, `TRACECAT_HEALTH_PATH=/api/health`,
  `TRACECAT_ALERT_WEBHOOK_URL` (secret webhook URL of a committed alert-triage
  workflow; can also be saved as `alertWebhookUrl` from **Integrations →
  Tracecat**), optional `TRACECAT_WEBHOOK_URL`, `TRACECAT_WEBHOOK_SECRET`,
  `TRACECAT_WEBHOOK_SECRET_HEADER`.
- Test: requests the health path through Caddy.
- Tracecat calls Babushka's `/api/v1/orchestration/*` endpoints with
  `X-Service-Token: $BABUSHKA_SERVICE_TOKEN`. It can start assessments, hunts,
  intel sync and AI remediation proposals but cannot approve or execute them.
- Reactive flow: when `alertWebhookUrl` is configured, a qualifying alert is
  posted to that Tracecat webhook with an idempotency key. The committed
  **Babushka Alert Triage** workflow calls back
  `PATCH /api/v1/orchestration/workflows/:executionId`. Core Tracecat services
  (`caddy`, `api`, `worker`, `executor`, `ui`, Postgres, Temporal, MinIO,
  Redis) run by default with tuned memory limits and `restart: unless-stopped`;
  `background-worker` is under the `workers` Compose profile and `agent-worker`,
  `litellm`, `agent-executor` under `agents` so the stack fits an 8 GiB VM.
  The integration reports `connected`. Verified retries:
  alert `6b2e6e8ac8de2efaceec828d` → Tracecat `wf_6388c4b5-0998-4d43-8b6e-50d3a2fcd02a`
  `succeeded` (8.2 s) alongside Shuffle `wf_643f0a44-bfd3-4e6e-a935-61d2f3a232f0`
  `succeeded` (26.0 s); alert `6b2e710a16ae491adeb02ad4` → Tracecat
  `wf_aa2f8c87-828b-48a8-9663-a88018cd64fc` `succeeded` (2.6 s) alongside
  Shuffle `wf_ea087659-4fe3-4565-b0ba-ba7e26cedc70` `succeeded` (4.1 s).
  Tracecat runs alongside Shuffle (dual dispatch), not as a replacement.
- Its UI/API is served through the TLS gateway at `https://localhost:8510`
  (upstream `http://caddy:8510` on the private bridge; Tracecat's internal
  Caddy forces `X-Forwarded-Proto https`); the webhook URL is shown in the
  Tracecat UI under the committed workflow's **Webhook** tab and uses
  `https://tls-gateway:8510/...`. Re-commit the workflow and update
  `TRACECAT_ALERT_WEBHOOK_URL` if the webhook is rotated.

## AlienVault OTX

- Env: `OTX_BASE_URL=https://otx.alienvault.com/api/v1`, `OTX_API_KEY`.
- **Public mode (no key):** the integration test and
  `POST /api/v1/intel/external-check` use OTX's unauthenticated indicator
  lookup endpoints (rate-limited, informational context, never a verdict), so
  the integration reports `connected`. Subscribed pulse sync is not available
  without a key: `POST /api/v1/intel/sync/otx` returns `409` with an explicit
  message and nothing is marked as synced.
- **Authenticated (`OTX_API_KEY` set):** sync pulls subscribed pulses and
  normalizes indicators (IP, domain, URL, hashes, CVE). The key can be saved
  from **Integrations → AlienVault OTX** and is encrypted at rest.
- Enrichment skips private (RFC 1918) IPs for non-domain observables, so the
  lab's `172.30.46.42` alert records no external lookup rather than a lookup
  error.
- State in this lab: `connected` in public lookup mode. External check
  returned 50 pulses for `162.243.103.246` and `example.com`, `not_found` for
  `8.8.8.8`; subscribed pulse sync awaits a key from an OTX account.

## TAXII / STIX

- Env: `TAXII_URL` or `TAXII_API_ROOT`, `TAXII_COLLECTION_ID`,
  `TAXII_USERNAME`/`TAXII_PASSWORD` or `TAXII_TOKEN`, `TAXII_VERIFY_TLS`.
- The lab ships a local read-only **TAXII 2.1 sidecar** (`./taxii`, Compose
  service `taxii`, `http://taxii:9000` internal upstream,
  `https://tls-gateway:8620` in-network and `https://localhost:8620` on the
  host). It refreshes hourly from public feeds (abuse.ch Feodo Tracker C2
  IPs and OpenPhish URLs), serves them as STIX 2.1 `indicator` objects in
  collection `babushka-public-intel` behind `TAXII_TOKEN`, and refuses to start
  when the token is empty.
- Test: discovery against the collection. Sync fetches indicators
  incrementally and normalizes their STIX patterns (`ipv4-addr:value`,
  `url:value`, ...).
- State in this lab: `connected`; sync fetched 305 indicators (5 Feodo IPv4,
  300 OpenPhish URLs) with no errors.

## Dolphin (local AI)

- Env: `DOLPHIN_PROVIDER=ollama`, `DOLPHIN_BASE_URL=https://tls-gateway:11434`,
  `DOLPHIN_MODEL=dolphin3:latest`, `DOLPHIN_NUM_CTX`, `DOLPHIN_TEMPERATURE`.
  The gateway's internal `:11434` listener terminates TLS from the API and
  forwards to host Ollama at `http://host.docker.internal:11434` with a
  `Host` rewrite (loopback HTTP hop).
- Test: `GET /api/tags` (Ollama) or `GET /v1/models` (OpenAI-compatible) and
  verifies the configured model is installed. See
  [Local Dolphin AI](DOLPHIN_LOCAL_AI.md).

## Execution adapter

- Env: `EXECUTOR_ADAPTER` (`disabled` | `ssh` | `ansible`),
  `EXECUTOR_SSH_USER`, `EXECUTOR_SSH_PORT`, `EXECUTOR_SSH_PRIVATE_KEY_PATH`,
  `EXECUTOR_SSH_HOST_KEY_SHA256`, `EXECUTOR_ANSIBLE_BIN`,
  `EXECUTOR_ANSIBLE_INVENTORY`, `BABUSHKA_REQUIRE_HOST_KEY_VERIFICATION`.
- State in this lab: disabled (`enabled: false`, missing `sshHostKeySha256`).
  It is the only path used for scan execution and approved remediation
  scripts; the AI never calls it directly. Script remediation stays fail-closed
  (`BABUSHKA_REMEDIATION_ENABLED=false`, `EXECUTOR_ADAPTER=disabled`). See
  [Remediation security](REMEDIATION_SECURITY.md).

## Lynis and OpenSCAP

- Env: `LYNIS_ENABLED=false` + `LYNIS_BINARY`; `OPENSCAP_ENABLED=false` +
  `OPENSCAP_BINARY`, `OPENSCAP_DATASTREAM`, `OPENSCAP_PROFILE`.
- Both are disabled (`enabled: false`, reported `configuration_incomplete`) and
  run over the execution adapter against assets in
  `BABUSHKA_SCANNER_TARGET_ALLOWLIST` (max
  `BABUSHKA_SCANNER_MAX_ASSETS_PER_RUN`) when enabled.

## Ingest webhooks (Suricata / Fail2ban / generic)

- Env: `BABUSHKA_INGEST_SECRET`, `BABUSHKA_INGEST_REQUIRE_SIGNATURE=true`,
  `BABUSHKA_INGEST_REPLAY_WINDOW_SECONDS=300`.
- Endpoints: `POST /api/v1/ingest/suricata`, `/fail2ban`, `/generic`, `/wazuh`.
  See [Reactive workflow](REACTIVE_WORKFLOW.md) for the signature format.
- The Compose `suricata-forwarder` signs and submits Suricata `eve.json` alerts
  to `https://tls-gateway:8612/api/v1/ingest/suricata`, trusting the lab Root CA
  through the read-only `ca-bundle.pem` mount (`NODE_EXTRA_CA_CERTS`); Fail2ban
  remains a webhook source adapter without a configured forwarder in this lab.

## Dolphin hunt planning

The Threat Hunting page accepts a plain-language request. Dolphin can select
only IDs returned by the existing fixed scenario catalog and cannot author
queries, call tools, or start a hunt. The analyst reviews the scenarios and
explicitly confirms a separate read-only Wazuh Indexer query. Dolphin's other
functions analyze stored findings and hunting results.

## Expected state in this lab

After the full stack is running and the integrations are configured as in
`.env` + MongoDB, **9 of 12 integrations are connected**: `wazuh`, `thehive`,
`cortex`, `shuffle`, `dfir`, `tracecat`, `otx` (public lookup mode), `taxii`
(local sidecar) and `dolphin`. `executor`, `lynis` and `openscap` are
`configuration_incomplete` because they are deliberately disabled; the
Integrations page labels them `DISABLED`. The exact latest result is stored in
`GET /api/v1/integrations` and shown on the **Integrations** page. After the
TLS migration the same 9/12 result was re-verified through the audited API
(`scripts/tls/apply-tls-integrations.mjs`), with every stored integration URL
on `https://tls-gateway:*` and `verifyTls: true`.
