# Deployment

## Prerequisites

- Docker Engine / Docker Desktop with Compose v2 (`include` and profiles are used).
- About 8 GB RAM minimum for the full lab stack; image downloads are several GB
  and `wazuh.indexer` plus Tracecat services are the largest consumers.
- Ollama on the Windows host with `dolphin3:latest` pulled (`ollama list`).
- Linux endpoints (the existing `ws-042` and `srv-db01` containers or lab VMs)
  only if controlled remediation is enabled.

## Configure

```bash
cp .env.example .env
node -e "console.log(require('crypto').randomBytes(32).toString('base64'))"   # APP_ENCRYPTION_KEY (exactly 32 bytes, base64)
openssl rand -hex 32    # BABUSHKA_SERVICE_TOKEN
openssl rand -hex 32    # BABUSHKA_INGEST_SECRET
openssl rand -hex 32    # WAZUH_INGEST_SECRET
openssl rand -hex 32    # SHUFFLE_INGEST_SECRET
openssl rand -hex 32    # TAXII_TOKEN (bearer token for the local TAXII 2.1 sidecar)
openssl rand -hex 32    # DFIR_TOKEN (bearer token for the Velociraptor DFIR wrapper)
openssl rand -hex 24    # BABUSHKA_MONGO_PASSWORD (also update MONGODB_URI)
```

Generate the private TLS PKI before the first start. Certificates and keys are
written to `gateway/certs/` and are gitignored:

```powershell
# Windows: build the local API image once, then run the OpenSSL script inside it
docker compose --env-file .env build babushka-api
powershell -ExecutionPolicy Bypass -File scripts\tls\generate-pki.ps1
# Import gateway/certs/root-ca.crt into Cert:\CurrentUser\Root (non-interactive)
powershell -ExecutionPolicy Bypass -File scripts\tls\trust-root-ca.ps1
```

```bash
# Linux/macOS with openssl installed (or use the Windows wrapper above)
./scripts/tls/generate-pki.sh
# Then import gateway/certs/root-ca.crt into your browser/OS trust store
```

`generate-pki.ps1` forwards `-LeavesOnly` and `-Force` to
`generate-pki.sh`. `gateway/certs/manifest.txt` records the Root/Issuing CA and
leaf SHA-256 fingerprints, SANs and expiry dates.

Set every placeholder. Points that matter:

- `APP_ENCRYPTION_KEY` must decode to exactly 32 bytes; rotating it makes
  previously stored integration secrets unreadable (re-enter them).
- `BABUSHKA_BOOTSTRAP_ADMIN_PASSWORD` must satisfy the password policy (at least
  12 characters with lower, upper, digit and symbol, not containing the account
  name or "Babushka", not a common password). The bootstrap admin is created
  only when no active administrator exists. Change it after the first login
  (Settings → Change password).
- `BABUSHKA_PUBLIC_ORIGIN` / `BABUSHKA_ALLOWED_ORIGINS` must match the browser
  URL (`https://localhost:8610`, optionally `https://127.0.0.1:8610`).
  `BABUSHKA_COOKIE_SECURE=true` is the default behind the TLS gateway and
  `BABUSHKA_TRUST_PROXY=2` covers the two browser hops
  (`tls-gateway` → `babushka-web` → API). `PUBLIC_APP_URL` is
  `https://localhost:${PUBLIC_APP_PORT}` and `TRACECAT__ALLOW_ORIGINS` matches
  it.
- **TLS edge gateway**: `tls-gateway` (`caddy:2.10.2-alpine`,
  `gateway/Caddyfile`) is the only service publishing host ports (8610 on
  `0.0.0.0`, the other nine on `127.0.0.1`). It reads
  `gateway/certs/<service>.crt|key` (fullchain = leaf + Issuing CA) and the
  existing `wazuh-certs` root CA; the API and Suricata forwarder mount only
  `gateway/certs/ca-bundle.pem` read-only with `NODE_EXTRA_CA_CERTS` in
  `compose.yaml`. No `BABUSHKA_TLS_*` env override is required.
- Set fresh values for `WAZUH_API_PASSWORD`, `WAZUH_INDEXER_PASSWORD`, and
  `WAZUH_DASHBOARD_PASSWORD`. Set the matching API password in
  `wazuh/dashboard/wazuh.yml`; update the admin and dashboard service-user
  password hashes in `wazuh/indexer/internal_users.yml` to match before
  starting the stack.
- `DOLPHIN_BASE_URL=https://tls-gateway:11434`, `DOLPHIN_MODEL=dolphin3:latest`.
  The gateway's internal `:11434` listener verifies against the lab PKI from
  the API, then forwards to the host Ollama at
  `http://host.docker.internal:11434` (rewriting `Host` because Ollama rejects
  unknown Host headers with 403). `tls-gateway` and `babushka-api` have
  `extra_hosts: host.docker.internal:host-gateway`. If Ollama refuses
  connections, bind it with `OLLAMA_HOST=0.0.0.0:11434` in Windows, restart
  Ollama, and allow TCP 11434 only from the local subnet in Windows Firewall.
  In Docker Desktop the `host.docker.internal` route normally reaches a
  loopback-bound Ollama too.
- Optional containerised Ollama: set `DOLPHIN_BASE_URL=http://ollama:11434` and
  start with `--profile container-ollama`; pull the model with
  `docker compose exec ollama ollama pull dolphin3:latest` (or use the
  `ollama-models` one-shot service). This container-to-container hop stays HTTP
  inside the private `soc` bridge.
- Keep `BABUSHKA_REMEDIATION_ENABLED=false` and `EXECUTOR_ADAPTER=disabled`
  until the checklist in [Remediation security](REMEDIATION_SECURITY.md) is met.
- Local TAXII 2.1 sidecar: `TAXII_TOKEN` (required — an empty token makes the
  `taxii` container exit), `TAXII_COLLECTION_ID=babushka-public-intel`,
  `TAXII_PORT=8620`, `TAXII_REFRESH_SECONDS=3600`, optional `TAXII_FEODO_URL`
  and `TAXII_OPENPHISH_URL`. The API reaches it at
  `TAXII_URL=https://tls-gateway:8620` and
  `TAXII_API_ROOT=https://tls-gateway:8620/api/v1`; the same values plus the
  token are saved on the `taxii` integration
  (`PUT /api/v1/integrations/taxii`). Before first use run
  **Integrations → TAXII → Test** and `POST /api/v1/intel/sync/taxii` (or wait
  for the 30-minute `intel-sync` job).
- Reactive Tracecat alert triage: in the Tracecat UI
  (`https://localhost:8510`) commit the **Babushka Alert Triage** workflow, open
  its **Webhook** tab and copy the secret webhook URL into
  `TRACECAT_ALERT_WEBHOOK_URL` (or save it as `alertWebhookUrl` on the
  `tracecat` integration). The workflow uses the workspace secret
  `babushka.SERVICE_TOKEN` (= `BABUSHKA_SERVICE_TOKEN`) to call
  `PATCH /api/v1/orchestration/workflows/:executionId` back on Babushka.
  Qualifying alerts are dispatched to Tracecat **and** the Shuffle prevention
  workflow (dual dispatch); neither approves or executes containment.
- Shuffle prevention workflow: `SHUFFLE_URL=https://tls-gateway:5001`,
  `SHUFFLE_API_KEY`, `SHUFFLE_WEBHOOK_URL` (the committed
  `babushka-alert-prevention` hook) and `SHUFFLE_INGEST_SECRET`. The workflow's
  HTTP node calls
  `POST http://babushka-api:8080/api/v1/orchestration/prevention/check` with
  `x-service-token: <BABUSHKA_SERVICE_TOKEN>` (private `soc` bridge HTTP hop);
  its callback PATCHes `/api/v1/orchestration/workflows/:executionId`. On
  Docker Desktop orborus runs with `SHUFFLE_SWARM_CONFIG=disabled`,
  `SHUFFLE_SKIP_PIPELINES=true`, `SHUFFLE_PIPELINE_ENABLED=false`,
  `ORBORUS_CONTAINER_NAME=tp6-shuffle-orborus-1`. See
  [Decision Desk](DECISION_DESK.md).
- TheHive / Cortex: `THEHIVE_URL=https://tls-gateway:9000`, `THEHIVE_API_KEY`,
  `THEHIVE_API_STYLE=v4`, `THEHIVE_ORGANISATION=babushka`,
  `CORTEX_URL=https://tls-gateway:9001`, `CORTEX_API_KEY`; the Decision Desk
  investigation uses both. Set `CORTEX_JOBS_HOST_PATH` to an absolute directory
  visible to the Docker daemon; it is mounted at the same path in the Cortex
  container for analyzer jobs.
- Velociraptor DFIR: `DFIR_TOKEN` (must match on the `dfir` container and the
  `dfir` integration), `DFIR_URL=https://tls-gateway:9010`, `VELOX_PASSWORD`
  for the Velociraptor GUI (`https://localhost:8889`). Velociraptor clients are not
  baked into `endpoint/Dockerfile`; see [EDR and DFIR](EDR_DFIR.md) for the
  per-endpoint start command after container recreation.
- OTX: leave `OTX_API_KEY` empty to run in public indicator-lookup mode
  (`connected`; external checks and alert enrichment work, subscribed pulse
  sync returns 409). Add a key from an OTX account to enable
  `POST /api/v1/intel/sync/otx`.

`.env` doubles as the Tracecat Compose env file (its `NODE_ENV`,
`PUBLIC_APP_PORT`, etc. belong to Tracecat). Do not rename Babushka variables
to those names.

## Start

```bash
docker compose --env-file .env up -d --build
docker compose --env-file .env ps
docker compose --env-file .env logs --tail=200 babushka-api
```

The first start pulls Wazuh 4.14.9, Tracecat 1.3.1, Caddy, Postgres, Redis,
MinIO and builds the endpoint images. On slow or flaky networks retry
`docker compose --env-file .env pull <service>` per service rather than removing
volumes. Services:

- `babushka-mongo`, `babushka-api`, `babushka-web` — Babushka platform.
- `tls-gateway` — Caddy TLS edge for all ten host-exposed UIs/APIs plus four
  internal-only HTTPS listeners (`:5500` Wazuh manager API, `:9200` Wazuh
  indexer, `:9010` DFIR wrapper, `:11434` host Ollama). Requires the generated
  `gateway/certs` (run `scripts/tls/generate-pki.*` first). Backing containers
  publish no host ports.
- `taxii` — local read-only TAXII 2.1 sidecar (`./taxii`, image
  `babushka-taxii:2.1`) serving public Feodo Tracker / OpenPhish indicators as
  STIX 2.1 objects; in-network `http://taxii:9000` (behind the gateway),
  API at `https://tls-gateway:8620`, host `https://localhost:8620`
  (`TAXII_PORT`), healthcheck `/healthz`.
- `wazuh-certs`, `wazuh.indexer`, `wazuh.manager`, `wazuh.dashboard` — Wazuh
  (manager image carries the `custom-babushka` Integrator and the five timed
  `firewall-drop*` active-response blocks).
- `ws-042`, `srv-db01` — lab Linux endpoints with the Wazuh agent and a baked
  Velociraptor client supervised by the entrypoint; identity/writeback is kept
  on a per-endpoint named volume (`ws-042-velox`, `srv-db01-velox`). The
  Wazuh manager image also carries a supervised Velociraptor client.
- `shuffle-orborus`, `shuffle-backend`, `shuffle-frontend`,
  `shuffle-opensearch` — Shuffle prevention workflow engine (UI on
  `https://localhost:3001`; `shuffle/nginx.conf` rewrites its API base to
  `https://localhost:5001`).
- `thehive`, `cortex`, `cortex-es` — case management and observable analysis.
- `velociraptor`, `dfir` — Velociraptor server (GUI
  `https://localhost:8889`) and the allow-listed DFIR HTTP wrapper
  (`https://tls-gateway:9010` from the API; `http://dfir:9010` internal).
- `suricata`, `suricata-forwarder` — network IDS sharing `srv-db01`'s network
  namespace and the signed eve.json forwarder.
- Tracecat (included from the checked-in `tracecat/compose.yml`): core
  services run by default — `caddy`, `api`, `worker`, `executor`, `ui`,
  `migrations`, `postgres_db`, `temporal_postgres_db`, `temporal`, `minio`,
  `minio-init`, `redis`. Optional services are gated by Compose profiles:
  `background-worker` under `workers`; `agent-worker`, `litellm` and
  `agent-executor` under `agents`. The integration reports `connected` and
  reactive alert triage succeeds alongside Shuffle (dual dispatch). Enable
  optional profiles when the Docker VM has headroom:
  `docker compose --profile workers up -d` / `--profile agents up -d` from
  `tracecat/` (or using the root compose with those profiles).
- Optional profiles: `--profile network` (`fail2ban`, ...) and
  `--profile container-ollama` (`ollama`, `ollama-models`).
- Core services carry `restart: unless-stopped` so the stack returns after a
  Docker Desktop restart. Endpoint Velociraptor clients, Wazuh enrolment keys
  and Velociraptor writeback are persisted on named volumes
  (`ws-042-velox`, `srv-db01-velox`, `wazuh-manager-velox` and endpoint
  state volumes).

## Verify

```bash
# Windows curl.exe (Schannel): add --ssl-no-revoke; on Linux/macOS omit it.
CA=gateway/certs/root-ca.crt
curl -s --cacert "$CA" --ssl-no-revoke https://localhost:8610/api/v1/health  # platform health JSON (via nginx)
curl -s --cacert "$CA" --ssl-no-revoke https://localhost:8610/health          # API liveness through nginx
curl -s --cacert "$CA" --ssl-no-revoke https://localhost:8612/health          # API liveness direct
curl -s --cacert "$CA" --ssl-no-revoke https://localhost:8612/ready           # Mongo readiness
curl -s --cacert "$CA" --ssl-no-revoke https://localhost:8610/healthz         # nginx itself
curl -s --cacert "$CA" --ssl-no-revoke https://localhost:8620/healthz         # TAXII sidecar (counts + last refresh)
# Full live verification: PKI chain, TLS 1.3, HSTS, plain-HTTP rejection on all 10 host ports
node scripts/tls/verify-tls.mjs
```

`verify-tls.mjs` also checks each leaf against the Root/Issuing CA, SANs,
expiry/398-day limit and that every host port rejects plain HTTP (Caddy 400).
Expected: all 10 host endpoints `PASS`.

Open the UIs:

- Babushka: `https://localhost:8610` — sign in as `admin@babushka.local` with
  `BABUSHKA_BOOTSTRAP_ADMIN_PASSWORD` (the bootstrap admin must change this
  initial password from **Settings**). Additional accounts are created by an
  admin under **Users & Access**; analyst/operator accounts get
  `mustChangePassword=true` and are prompted to change it at first login.
  Each new password must satisfy the policy (12+ characters, upper/lower,
  digit, symbol, not containing the account name or name, not common).
- Wazuh dashboard: `https://localhost:8453` — use the credentials you
  configured for the Wazuh indexer and dashboard service user. The gateway
  verifies the dashboard's native certificate against `wazuh-certs/root-ca.pem`.
- Tracecat: `https://localhost:8510` — first user is promoted to superadmin per
  `TRACECAT__AUTH_SUPERADMIN_EMAIL` (`analyst@soc-lab.org`).
- Shuffle: `https://localhost:3001` (API `https://localhost:5001`)
- TheHive: `https://localhost:9000` — Cortex: `https://localhost:9001`
- Velociraptor: `https://localhost:8889`
- TAXII: `https://localhost:8620`

Inside the `soc` network the API uses the gateway's internal HTTPS listeners:
`https://tls-gateway:5500` (Wazuh manager API), `https://tls-gateway:9200`
(Wazuh indexer), `https://tls-gateway:9000`, `https://tls-gateway:9001`,
`https://tls-gateway:5001`, `https://tls-gateway:8510` (Tracecat's internal
Caddy), `https://tls-gateway:8620` (TAXII), `https://tls-gateway:8889`,
`https://tls-gateway:9010` (DFIR wrapper) and `https://tls-gateway:11434`
(Ollama). All stored integrations use `verifyTls: true` and the API trusts the
lab Root CA through `NODE_EXTRA_CA_CERTS=/etc/babushka/tls/ca-bundle.pem`.
`WAZUH_VERIFY_TLS=true`; the gateway verifies dashboard/indexer upstreams with
the Wazuh CA while the manager's self-signed `CN=wazuh.com` API uses
skip-verify inside the private bridge. A few container-internal links (Wazuh
integrator → Babushka ingest, Shuffle worker → backend/API, gateway-to-host
Ollama) remain plain HTTP inside the private `soc` bridge or host loopback;
see [Security](SECURITY.md#honest-boundaries). Re-run
`node scripts/tls/apply-tls-integrations.mjs` after recreating containers or
importing an existing MongoDB so stored integration settings point at the HTTPS
gateway (it also runs **Test all**).

## Lifecycle

```bash
docker compose --env-file .env stop
docker compose --env-file .env start
docker compose --env-file .env up -d --build          # rebuild changed Babushka images only
docker compose --env-file .env ps
```

Ordinary updates must not remove named volumes (`down -v` deletes Wazuh
indexer, `babushka-mongo` and Tracecat data). Back up `babushka-mongo`, the
Wazuh volumes and Tracecat's Postgres volume before upgrades; integration
configuration and secrets live in MongoDB and `.env`.

TLS certificate rotation: leaves expire after 397 days. Before expiry run
`scripts/tls/generate-pki.ps1 -LeavesOnly` (or `generate-pki.sh --leaves-only`)
and restart the gateway (`docker compose --env-file .env restart tls-gateway`);
the CA bundle stays the same, so no other container needs a new certificate
mount. Regenerating the Root CA (`-Force`/`--force`) requires re-importing
`gateway/certs/root-ca.crt` into client trust stores (and the API's CA mount is
a bind mount, so it picks up the new bundle on restart).

## Resource notes

Verified on an 8 GiB Docker Desktop VM (31 running containers with
`tls-gateway`, health memory ~6.0 GiB of ~7.6 GiB at pre-gateway verification:
6170 / 7756 MB):

- `tls-gateway` is capped at `mem_limit: 128m` (Caddy TLS termination is a few
  MB in practice); it adds one container to the 8 GiB VM.
- `wazuh.indexer` runs with `-Xms512m -Xmx512m` (`mem_limit` 1g).
- `shuffle-opensearch` and `cortex-es` run with 256 MB heaps; `thehive` uses
  `JAVA_OPTS -Xms128m -Xmx384m`; `suricata-forwarder` is capped at 96 MB.
- `babushka-mongo` uses `--wiredTigerCacheSizeGB 0.25`, `mem_limit: 1g`;
  `babushka-api` `mem_limit: 1g`; `babushka-web` `mem_limit: 128m`.
- Tracecat optional services are profile-gated (`workers`: background-worker;
  `agents`: agent-worker, litellm, agent-executor) so the core stack fits the
  8 GiB VM without OOM kills. Start them only when memory allows.
- `restart: unless-stopped` is set on Babushka, Wazuh, endpoints, Suricata,
  TheHive/Cortex, Shuffle, Velociraptor/DFIR and Tracecat core services, so a
  Docker Desktop restart recovers the stack automatically.
- If an image pull fails with TLS handshake/timeouts, retry that service; the
  Docker layer cache keeps already-downloaded layers.
- Avoid `docker image prune -a -f` during normal operation: it removes unused
  images, including locally built Babushka/forwarder images.
