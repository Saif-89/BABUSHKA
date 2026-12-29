# Troubleshooting

## API is unhealthy

```bash
docker compose --env-file .env ps
docker compose --env-file .env logs --tail=200 babushka-api tls-gateway
CA=gateway/certs/root-ca.crt   # Windows: add --ssl-no-revoke to curl.exe
curl -s --cacert "$CA" https://localhost:8612/health          # liveness
curl -s --cacert "$CA" https://localhost:8612/ready           # readiness (Mongo)
curl -s --cacert "$CA" https://localhost:8610/healthz         # nginx itself
curl -s --cacert "$CA" https://localhost:8610/api/v1/health   # platform health JSON
node scripts/tls/verify-tls.mjs                               # PKI + all 10 host endpoints
```

If HTTPS calls fail before reaching the API, check the `tls-gateway` container
and the TLS section below first; plain HTTP to any host port returns Caddy 400
by design.

- `ready` returns 503 until MongoDB is reachable; check
  `docker compose logs babushka-mongo` and that `MONGODB_URI` includes the
  same password as `BABUSHKA_MONGO_PASSWORD`.
- On startup the API validates `APP_ENCRYPTION_KEY` (must decode to 32 bytes),
  and creates the bootstrap admin only when no active admin exists and
  `BABUSHKA_BOOTSTRAP_ADMIN_PASSWORD` satisfies the policy.
- If the container is healthy but bind-mounted files changed, rebuild:
  `docker compose --env-file .env up -d --build babushka-api babushka-web`.
- If nginx returns 502 while the API is healthy directly, the API container may
  have been recreated and the web container may still have its old address.
  Rebuild/recreate `babushka-web`; nginx now refreshes Docker DNS every 10 s:
  `docker compose --env-file .env up -d --build babushka-web`.

## A hub page such as /assets returns 404 or a redirect

Vite build assets must be emitted under `/static/` (`assetsDir: 'static'` in
`frontend/vite.config.ts`) because `/assets` is a client-side route. nginx
serves `/static/` and falls back to `/index.html` for everything else. Rebuild
`babushka-web` after changing `frontend`.

## TLS / certificate errors

- **`tls-gateway` exits or restarts because certificate files are missing:**
  `gateway/certs/` is gitignored and must be generated before starting the
  stack. Run `docker compose --env-file .env build babushka-api` once (the
  Windows wrapper executes OpenSSL inside `tp6-babushka-api:latest`), then
  `scripts\tls\generate-pki.ps1` (or `scripts/tls/generate-pki.sh`). Check
  `gateway/certs/manifest.txt` exists, then
  `docker compose --env-file .env up -d tls-gateway`.
- **Browser error `NET::ERR_CERT_AUTHORITY_INVALID`:** clients only trust the
  Root CA and must not be asked to trust leaf certificates directly. Import
  `gateway/certs/root-ca.crt` into `Cert:\CurrentUser\Root`:
  `powershell -ExecutionPolicy Bypass -File scripts\tls\trust-root-ca.ps1`
  (uses `certutil -user -addstore -f root`, non-interactive), then restart the
  browser. Never import leaf private keys into a client. To remove the trust
  later: `certutil.exe -user -delstore root 50BFDFDFC0FB2560E724933A9215CF4BCDF8F0F6`.
- **`curl.exe` fails with `schannel: the revocation status is unknown`:** Windows
  Schannel cannot check CRL/OCSP for this private CA (no responder is deployed).
  Add `--ssl-no-revoke` and pass the CA explicitly:
  `curl.exe --ssl-no-revoke --cacert gateway\certs\root-ca.crt https://localhost:8610/health`.
  Node/OpenSSL clients (including `node scripts/tls/verify-tls.mjs`) perform
  the full chain check without that flag.
- **Plain HTTP on a host port returns `400 Bad Request`:** expected. Every host
  port is an HTTPS-only Caddy listener; use `https://` URLs/bookmarks. The
  internal-only listeners (`5500`, `9200`, `9010`, `11434`) are not published
  on the host at all.
- **Gateway cannot read certificates:** keep private keys in the host-side
  `gateway/certs` directory with restricted permissions (`0700` dir, `0600`
  keys). The gateway runs read-only with `cap_drop: [ALL]` plus
  `NET_BIND_SERVICE` and `DAC_READ_SEARCH` (needed to traverse/read host-owned
  key files); do not broaden permissions to `0777`.
- **Babushka redirects to `http://` or cookies lack `Secure`:** check
  `BABUSHKA_COOKIE_SECURE=true`, `BABUSHKA_TRUST_PROXY=2`,
  `BABUSHKA_PUBLIC_ORIGIN=https://localhost:8610` and
  `BABUSHKA_ALLOWED_ORIGINS`; `frontend/nginx.conf` maps
  `X-Forwarded-Proto` so the API sees HTTPS. Verify response headers with
  `curl.exe -sS -D - -o NUL --ssl-no-revoke --cacert gateway\certs\root-ca.crt https://localhost:8610/api/v1/auth/me`
  and the `Set-Cookie` flags on login.
- **Shuffle UI calls `http://localhost:5001` / mixed-content errors:** the UI
  bundle is built with a `http://localhost:5001` API base. Ensure
  `shuffle/nginx.conf` is mounted at `/etc/nginx/nginx.conf.tmpl:ro` in
  `compose.yaml` (the image entrypoint runs `envsubst` into
  `/etc/nginx/nginx.conf`), recreate `shuffle-frontend`, and confirm the built
  JS under `https://localhost:3001/assets/*.js` contains only
  `https://localhost:5001` references and that gzip is off (so `sub_filter`
  applies).
- **Tracecat login loops or API calls fail over HTTPS:** `.env` must keep
  `PUBLIC_APP_URL=https://localhost:8510`,
  `TRACECAT__ALLOW_ORIGINS=${PUBLIC_APP_URL}`, HTTPS webhook URLs, and
  `tracecat/Caddyfile` must force `X-Forwarded-Proto https` on its API
  upstream. The gateway routes `:8510` to Tracecat's internal `http://caddy:8510`;
  Tracecat's own Caddy publishes no host port.
- **Integration tests fail with TLS errors after migration:** stored
  integration settings live in MongoDB and override `.env`. Run
  `node scripts/tls/apply-tls-integrations.mjs` (audited admin API login,
  updates all 8 URL-bearing integrations to `https://tls-gateway:*` with
  `verifyTls: true`, runs **Test all**). Confirm `babushka-api` has
  `/etc/babushka/tls/ca-bundle.pem` mounted read-only and
  `NODE_EXTRA_CA_CERTS=/etc/babushka/tls/ca-bundle.pem`; check
  `docker logs tp6-tls-gateway-1` for upstream errors. The Wazuh manager
  upstream's skip-verify and the gateway-to-host Ollama HTTP hop are intentional
  and documented in [Security](SECURITY.md#honest-boundaries).
- **Ollama returns 403 through the gateway:** the `:11434` site block must set
  `header_up Host host.docker.internal:11434`; Ollama rejects other Host
  headers.
- **Rotating certificates:** leaf certificates last 397 days. Run
  `scripts\tls\generate-pki.ps1 -LeavesOnly` (or
  `scripts/tls/generate-pki.sh --leaves-only`) and
  `docker compose --env-file .env restart tls-gateway`; the API's CA bundle
  mount is unchanged. Regenerating the Root CA (`-Force`/`--force`) requires
  removing/re-importing the old Root CA in client trust stores. Run
  `node scripts/tls/verify-tls.mjs` after any rotation.

## Integration is disconnected / configuration_incomplete

Open **Integrations**, press **Test** (or run `POST
/api/v1/integrations/test-all`). `GET /api/v1/integrations` returns the state,
message and missing fields. Typical states:

| State | Meaning |
| --- | --- |
| `connected` | Live probe succeeded (for example Dolphin: Ollama reachable **and** model installed; OTX: public lookup reachable; TAXII: collection discoverable with the token) |
| `configuration_incomplete` | Required URLs/credentials missing or the integration is disabled — expected for executor, Lynis and OpenSCAP in this lab (TheHive, Cortex, Shuffle, DFIR are connected) |
| `disabled` | Integration or remediation execution intentionally turned off |
| `service_unavailable` | Timeout/network error reaching the dependency |
| `authentication_failed` | Credentials rejected (401/403) |
| `error` | Other provider error; message records the cause |

- **Saved database config overrides `.env`:** values saved from the Integrations
  page or `PUT /api/v1/integrations/:key` are stored in MongoDB and take
  precedence over env defaults. Update the integration there (or clear the
  override) if changing `.env` alone does not change the test result.
- **OTX:** `connected` in this lab means the public indicator lookup API is
  reachable; subscribed pulse sync still requires `OTX_API_KEY` and
  `POST /api/v1/intel/sync/otx` returns `409` until then. The scheduler's
  `intel-sync` summary reports that failure explicitly.
- **TAXII:** the local sidecar must be healthy (`curl -s --cacert
  gateway/certs/root-ca.crt https://localhost:8620/healthz` →
  `status: "ok"`); the API reaches it at `https://tls-gateway:8620`
  (upstream `http://taxii:9000` inside the bridge). If the integration test returns `authentication_failed`,
  the `TAXII_TOKEN` saved on the `taxii` integration differs from the token in
  the `taxii` container environment — align `.env`/integration settings and
  restart `taxii`. An empty `TAXII_TOKEN` makes the container exit (fail
  closed); check `docker compose logs taxii`. If `/healthz` shows
  `degraded`/feed errors, the sidecar kept its last successful snapshot and
  reported the feed failure; check outbound access to
  `feodotracker.abuse.ch` / `openphish.com`.
- **Tracecat unhealthy or OOM:** core Tracecat services run by default and
  `tracecat:connected` is expected. If the integration shows `error`, check
  `docker ps -a --filter name=tp6- | Select-String tracecat` and
  `tp6-caddy-1` / `tp6-api-1`. On an 8 GiB VM keep optional services off:
  `background-worker` is under the `workers` profile and `agent-worker`,
  `litellm`, `agent-executor` under `agents`; enable them only with memory
  headroom (`docker compose --profile workers up -d` or `--profile agents up -d`
  from `tracecat/`). If `TRACECAT_ALERT_WEBHOOK_URL` points to a restarted
  Tracecat, verify the committed workflow still has that webhook. Shuffle
  prevention and the Decision Desk do not depend on Tracecat.
- **TheHive / Cortex / Shuffle / DFIR:** these are connected in this lab and
  configured through `.env` + MongoDB. If one regresses to
  `configuration_incomplete`, open **Integrations → key** and check the
  URL/token fields; `GET /api/v1/integrations/:key` lists `missing` and
  `secretPresence` without revealing secrets.
- **Cortex analyzers fail:** `GET /api/v1/decisions/:id` →
  `investigation.cortex.analyzers[]` carries each job ID and result; the job's
  `errorMessage` is readable from Cortex (`GET https://localhost:9001/api/job/<id>`
  with the Cortex API key, trusting the lab Root CA). The earlier `JSONDecodeError` came from an empty
  `/job` inside analyzer containers. `compose.yaml` sets `job_directory` from
  `CORTEX_JOBS_HOST_PATH` and mounts that host path into the `cortex` container
  at the same path. Ensure the path is visible to the Docker daemon. Keep both
  settings aligned; with them, DShield Lookup and IP-API Geolocation both
  return `Success` (2/2) and the investigation reports `ok`.
- **Tracecat alert workflow:** if alerts show `workflow.status =
  pending_callback`, the Tracecat webhook was accepted but the committed
  workflow has not called back. Check the Tracecat UI run, that the workflow
  is committed, that `TRACECAT_ALERT_WEBHOOK_URL` still matches the workflow's
  Webhook URL, and that the workflow's HTTP node uses the workspace secret
  `babushka.SERVICE_TOKEN` to `PATCH
  http://babushka-api:8080/api/v1/orchestration/workflows/:executionId`. A
  Tracecat failure turns the execution and the alert workflow status `failed`
  with the error visible; a stale `pending_callback` expires via retention.

- **Dolphin / Ollama**: the API calls `https://tls-gateway:11434/api/tags`
  (verified against the lab Root CA) and must list `dolphin3:latest`; the
  gateway forwards to `http://host.docker.internal:11434` with a `Host` rewrite
  (Ollama returns 403 to unknown Host headers). On Windows run `ollama list` on
  the host; if needed set `OLLAMA_HOST=0.0.0.0:11434`, restart Ollama and allow
  TCP 11434 only from the local/Docker subnet in Windows Firewall.
- **Wazuh**: `wazuh.indexer` can take a minute to start; check
  `docker compose logs wazuh.indexer wazuh.manager`. `WAZUH_VERIFY_TLS=true`;
  the API verifies the gateway leaf against the lab Root CA, the gateway
  verifies the indexer/dashboard against `wazuh-certs/root-ca.pem` (SNI set),
  and only the manager's self-signed `CN=wazuh.com` upstream uses skip-verify
  inside the private bridge.
- **Tracecat**: health is probed at `https://tls-gateway:8510/api/health`
  (internal upstream `http://caddy:8510/api/health`); if Caddy is down the
  integration reports `service_unavailable`.
- Upstream failures on API routes return 503 (`upstream_unavailable`), 504
  (`upstream_timeout`) or 502 (`upstream_error`) with a request ID in the logs,
  not a generic 500.

## Alert processing fails with a CastError at enrichment.matches.0

`Cast to [string] failed ... at path "enrichment.matches.0"` means a Mongoose
schema regressed: an inline object literal containing a key literally named
`type` inside an array is misread by Mongoose as an array type declaration and
cast to `[String]`. In this codebase those arrays are declared through explicit
sub-schemas (`enrichmentMatchSchema`, `externalCheckSchema` in
`models/alerts.ts`, `huntingIntelMatchSchema` in `models/hunting.ts`).
`npm test` includes `schemas.test.ts` to catch this; rebuild `babushka-api`
after fixing and use **Reprocess** (or `POST /api/v1/alerts/:id/retry`) on
failed alerts.

## Webhook rejected

- `401 Missing webhook signature` / `Invalid webhook signature`: send
  `X-Babushka-Signature: sha256=<hex>` where hex is
  `HMAC-SHA256(secret, "<timestamp-header-value>.<raw-body>")`, and
  `X-Babushka-Timestamp` as ISO-8601 or Unix seconds/ms.
- `401 Webhook timestamp is outside the replay window`: clock skew or timestamp
  older than `BABUSHKA_INGEST_REPLAY_WINDOW_SECONDS` (default 300 s).
- `409 conflict` duplicate: the same `(source, raw body)` was already accepted;
  each delivery needs a unique event ID/timestamp.
- `503` "No ingestion secret is configured": set `BABUSHKA_INGEST_SECRET` (and
  `WAZUH_INGEST_SECRET` for Wazuh) or disable signatures only in an isolated
  lab with `BABUSHKA_INGEST_REQUIRE_SIGNATURE=false`.
- Malformed payloads are rejected before normalization; inspect the alert's
  errors / run `POST /api/v1/alerts/:id/retry` after fixing.

## Test event button returns 403

Synthetic events require `BABUSHKA_ALLOW_TEST_EVENTS=true` in `.env` (lab
default) **and** a role with `test:events` (analyst, operator, admin). The flag
is false by default when `NODE_ENV=production`.

## AI analysis fails

- `409 Local AI is not configured` or integration disabled: configure Dolphin.
- `Failed to connect to Ollama`: check host Ollama binding/firewall and the
  gateway hop `https://tls-gateway:11434/api/tags` (for example from the API
  container with Node `fetch`, which honors `NODE_EXTRA_CA_CERTS`), and
  `docker compose logs tls-gateway` for upstream errors.
- `model output failed strict JSON validation`: the analysis is stored as
  `failed` with validation errors; retry, or use a model better at JSON
  (`dolphin3:latest` is configured for this). Nothing is executed or approved
  from failed output.
- Analyses can take tens of seconds on CPU; the default timeout is 180 s
  (`BABUSHKA_AI_TIMEOUT_MS`).

## Remediation blocked

Check, in order: `BABUSHKA_REMEDIATION_ENABLED=true`; proposal status is
`pending_approval` with a `passed` validation; the script hash still matches
the approved hash; target is in `BABUSHKA_REMEDIATION_TARGET_ALLOWLIST`;
`EXECUTOR_ADAPTER` is `ssh`/`ansible` with credentials and (for SSH)
`EXECUTOR_SSH_HOST_KEY_SHA256` configured; the caller holds
`remediation:execute`. `GET /api/v1/remediation/stats` reports
`executionEnabled` and `allowlist`. `unverifiable` means bash/shellcheck were
missing on the validator host; the API image includes both.

## Audit chain verification

`GET /api/v1/audit/verify` returns `{ chainEnabled, valid, checked }` and
details of the first break if `valid=false`. Tampering with stored rows,
reordering or gaps fails verification; it is an integrity detector, not a
prevention control.

## Image pulls fail or hang

`ghcr.io` and Docker Hub can time out on slow/flaky links. Pull one service at
a time and retry; layers already downloaded are cached:

```bash
docker compose --env-file .env pull wazuh.manager
docker compose --env-file .env pull api ui
```

If a container OOMs on a small machine, lower Wazuh indexer heap or
Java/Node memory limits; a full stack needs roughly 8 GB RAM.

## Decision Desk

- **No decision appears after an alert:** confirm the alert passed the response
  policy (`policy.triggerSoar`) and check the **Workflows** page for a
  `babushka-alert-prevention` execution. If it is `pending_callback` or
  `failed`, inspect the Shuffle UI (`https://localhost:3001`) execution: the
  HTTP node must POST to `http://babushka-api:8080/api/v1/orchestration/prevention/check`
  with `x-service-token: $BABUSHKA_SERVICE_TOKEN` and the callback node must
  PATCH `.../orchestration/workflows/$exec.execution_id`. A `401` means the
  service token was missing or stale; a `400`/empty decision fields means the
  `event` parameter was not passed as `"$exec.event"` (Shuffle sends it as an
  escaped JSON string; the backend decodes it up to 3 times).
- **Shuffle workers cannot reach `babushka-api`:** on Docker Desktop orborus
  must run with `SHUFFLE_SWARM_CONFIG=disabled`, `SHUFFLE_SKIP_PIPELINES=true`,
  `SHUFFLE_PIPELINE_ENABLED=false`, `ORBORUS_CONTAINER_NAME=tp6-shuffle-orborus-1`
  so workers share the `tp6_soc` network namespace. Check
  `docker inspect tp6-shuffle-orborus-1 --format '{{json .HostConfig.NetworkMode}}'`.
- **Block request returns 409:** read the message. Typical causes: no source IP;
  loopback source; source equals target IP; no Wazuh agent for the target;
  decision has no linked incident; a block is already requested/approved/
  executed. A `403 Requester cannot approve their own response action` is the
  separation-of-duties rule working — sign in as a second analyst/admin.
- **Wazuh `PUT /active-response returned HTTP 400`:** Wazuh 4.14 resolves the
  command name against `etc/shared/ar.conf`, where a timed command embeds its
  timeout (`firewall-drop600`, `firewall-drop1800`, `firewall-drop3600`,
  `firewall-drop21600`, `firewall-drop86400`). Verify the five commands exist
  in `docker exec tp6-wazuh.manager-1 cat /var/ossec/etc/shared/ar.conf` and
  that `ossec.conf` has the five dummy-rule `<active-response>` blocks, then
  restart the manager. The decision goes to `block_failed`; request a new
  action afterwards.
- **Verification says `block_executed` not `blocked`:** telemetry verification
  searches the Wazuh indexer for alerts from the source IP after execution.
  `subsequentEvents > 0` or an inconclusive search keeps the decision at
  `block_executed`; re-run `POST /decisions/:id/block/verify`. Zero subsequent
  alerts is supporting evidence, not proof — the report says so.
- **Block expired:** the firewall-drop is timed. After the timeout the Wazuh
  agent removes its rule (`RULE_ABSENT` in the agent's `firewall-drop` log).
  Request a longer profile (rounded up to the next registered timeout) if the
  investigation still needs containment.
- **Status / counters look wrong after generating a report:** report generation
  sets a decision with an executed response action to `blocked` (verified) or
  `block_executed` (verification pending), never `report_ready`. `open` counts
  pending, investigating, block_requested, block_approved and report_ready;
  `blocked` + `block_executed` count as contained. Regenerate the report after
  any status correction so section 1 matches.
- **Report contains stale investigation results:** report generation snapshots
  stored evidence at that moment. Re-run the investigation (for example after
  DFIR flows finish so rows appear), then generate a new report version.

## Suricata forwarder and alert retries

- **Forwarder OOM / not forwarding:** the forwarder reads a bounded window per
  poll (`MAX_CHUNK_BYTES=512 KiB`) and caps an unterminated partial line at
  `MAX_PARTIAL_BYTES=1 MiB`, under a 96 MiB container limit. Check
  `docker inspect tp6-suricata-forwarder-1 --format "{{json .State.Health}}"`:
  expected `status: ok`, `alertsSeen`/`forwarded` counts, `duplicates`
  equal to replayed alerts and `failed: 0`. The forwarder posts to
  `https://tls-gateway:8612/api/v1/ingest/suricata` and trusts
  `gateway/certs/ca-bundle.pem` via `NODE_EXTRA_CA_CERTS`; if `failed` rises
  and logs show `fetch failed`, check that `tls-gateway` is healthy, the CA
  bundle exists, and the gateway leaf is valid (`verify-tls.mjs`). After a
  restart it re-reads
  `eve.json` from offset 0; Babushka rejects byte-identical replays with 409,
  which the forwarder counts as delivered, so alert totals do not inflate.
  Rebuild the local image with
  `docker compose --env-file .env build suricata-forwarder` only when its
  source changes (avoid pruning the local image).
- **Retried alert still shows the old workflow error:** fixed in
  `alertService.retryAlert()` — after saving the queued alert it runs
  `Alert.updateOne({ _id }, { $unset: { workflow: 1 } })` so the new dispatch
  can write fresh Tracecat/Shuffle outcomes. Verified: `6b2e6e8ac8de2efaceec828d`
  attempts 2 and `6b2e710a16ae491adeb02ad4` attempts 3 are both `processed`
  with Tracecat and Shuffle `succeeded` and no `workflow.error`. Old rows from
  the historical outage remain `processed_with_errors` until individually
  retried; an alert retry can also produce a new Decision Desk item through
  the Shuffle prevention workflow for a qualifying new event ID.
- **Stack after a Docker Desktop restart:** `restart: unless-stopped` brings
  the 31 long-running containers (including `tls-gateway`) back automatically; one-shot services
  (`migrations`, `minio-init`, `wazuh-certs`) exit 0 after completing. Check
  `docker ps --filter "name=tp6-"`, then health and integration states. If an
  endpoint or Wazuh manager lost its Velociraptor client, verify the named
  volumes above; identities are persisted and should reconnect without manual
  client copying.

## DFIR / Velociraptor

- **EDR coverage below 3/3:** coverage counts assets that are EDR-covered,
  online (last seen within 5 minutes) and have an active Wazuh agent. All
  three managed assets (`wazuh.manager`, `ws-042`, `srv-db01`) are expected to
  be covered. Historical offline clients remain listed; coverage picks the
  most recently seen client per asset hostname/FQDN. If `wazuh.manager` or an
  endpoint shows offline, check the Velociraptor server container, the
  client's named volume (`wazuh-manager-velox`, `ws-042-velox`,
  `srv-db01-velox`) and the client log:
  `docker exec tp6-srv-db01-1 tail -n 50 /var/log/velociraptor-client.log`.
- **Endpoint recreated and its Velociraptor client is missing:** the client is
  baked into `endpoint/Dockerfile` and started by `entrypoint.sh` in a
  supervised loop; config/writeback and Wazuh keys live on per-endpoint named
  volumes. Check that the volumes (`ws-042-velox`, `srv-db01-velox`,
  `wazuh-manager-velox` and Wazuh state volumes) are mounted and not removed,
  then `docker exec tp6-srv-db01-1 ps aux | grep velociraptor` and inspect
  `/var/log/velociraptor-client.log`. A client reconnects with its persisted ID;
  `GET /api/v1/dfir/clients` shows fresh `lastSeenAt` timestamps.
- **Collection returns 0 rows:** the flow was still `RUNNING` when the
  investigation's wait window closed (15 s initial wait plus up to 30 s of
  3 s-interval polling). `GET /api/v1/dfir/collections/:id/results`
  reconciles the collection against live flows and returns rows once the flow
  is `FINISHED`; re-run the investigation to record rows on the decision.
  Only `FINISHED` counts as completed; pending flows are shown as queued with
  0 rows, never faked.
- **Multi-source artifact returns 0 rows in the wrapper:** `Generic.Client.Info`
  needs its source passed explicitly (`BasicInformation`, `LinuxInfo`,
  `DetailedInfo`); the wrapper's `fetchResults()` queries each source listed in
  `artifacts_with_results` with `flow_results(client_id, flow_id, artifact,
  source)`. Single-source artifacts such as `Linux.Sys.Pslist` work through the
  same path. Rebuild `dfir` (`docker compose --env-file .env up -d --build dfir`)
  after editing `dfir/server.mjs`.
- **DFIR integration `authentication_failed`:** `DFIR_TOKEN` on the `dfir`
  container and the `dfir` integration secret (env `DFIR_TOKEN` or the saved
  override) must match. The wrapper exits at startup if `DFIR_TOKEN` is empty.
- **Old offline clients / queued collections:** historical offline clients and
  their queued collections could not be removed through the tried VQL calls;
  they are harmless and hidden from coverage by the most-recent-client rule.

## Vulnerabilities and compliance

- **Vulnerabilities summary is empty:** run **Run OSV scan**
  (`POST /api/v1/vulnerabilities/scan`) or trigger an assessment with source
  `osv`. If the OSV API is unreachable the scan records per-asset errors in
  `summary.lastScan`; nothing is fabricated.
- **Wazuh vulnerability findings never appear:** expected in this lab —
  `WAZUH_VULNERABILITY_DETECTION=false` (integration setting
  `vulnerabilityDetection`). The assessment skips that source with a recorded
  reason; OSV supplies CVE findings.
- **Compliance page says Wazuh is not connected:** compliance is a live SCA
  query, not stored data. Fix the `wazuh` integration first; if an individual
  asset fails, its row shows `error` and the overview counts it in
  `assetsWithErrors` without zeroing the other assets.
- **Policy modal shows odd framework names or wrong invalid counts:** Wazuh raw
  checks are flat items with `compliance: [{ key, value }]` and results
  `passed` / `failed` / `not applicable`. The backend maps `compliance` entries
  to their `key` strings (deduped per check) and maps `not applicable` to
  `invalid`. Rebuild `babushka-api` after changing
  `backend/src/integrations/wazuh.ts`.
- **Score differs from Wazuh's own number:** Babushka's score is
  `passed / (passed + failed)`; invalid (`not applicable`) checks are excluded
  from the denominator and shown in their own tab.

## Data recovery

Back up `babushka-mongo` (`docker run --rm -v tp6_babushka-mongo:/data -v
"$PWD":/backup mongo:7.0 mongodump ...` or `mongodump` from inside the
container), the Wazuh volumes (`wazuh-indexer`, `wazuh-etc`, ...) and
Tracecat's Postgres volume separately. Do **not** run `docker compose down -v`
or delete named volumes for ordinary updates — it destroys the lab state.
