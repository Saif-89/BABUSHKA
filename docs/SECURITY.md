# Security

## Implemented controls

- **Authentication**: email + password login. Passwords are hashed with
  scrypt and never returned. Password policy requires ≥12 characters with
  lower/upper/digit/symbol and forbids common or account-derived passwords.
  Repeated failures lock the account temporarily.
- **Sessions**: opaque random session tokens; only a SHA-256 hash is stored in
  MongoDB (`sessions` collection). Cookie `babushka_session` is `HttpOnly`,
  `SameSite=Lax`, `Secure` (`BABUSHKA_COOKIE_SECURE=true` behind the TLS edge
  gateway), TTL `BABUSHKA_SESSION_TTL_HOURS` (12 h default), revoked on logout
  and password change. The CSRF cookie is also `Secure` and `SameSite=Lax`.
- **CSRF**: double-submit cookie. `babushka_csrf` (readable by the SPA) must be
  echoed in `x-babushka-csrf` for every state-changing `/api/v1` request that
  carries a session cookie; `Origin` is checked against the allowlist when
  present. Service-token and bearer callers are exempt.
- **RBAC**: four roles — `viewer` (read-only), `analyst` (triage, run
  assessments/hunts, propose and approve remediation, analyze with AI, test
  events), `operator` (asset writes, run assessments, execute remediation,
  integration tests, test events) and `admin` (all permissions including user
  management, integration writes, settings, audit). `remediation:approve` and
  `remediation:execute` are separate permissions. See
  `backend/src/core/permissions.ts` for the authoritative matrix.
- **Input validation**: Zod schemas at every route boundary, 2 MB JSON body
  limit (256 KB urlencoded), `express-mongo-sanitize` body middleware,
  `strictQuery` and explicit scalar/allowlisted filters for MongoDB queries.
  Mongoose's `sanitizeFilter` is deliberately **not** enabled because it wraps
  trusted server-side `$in`/`$lt`/`$exists` operators and breaks casting;
  request bodies are never spread directly into filters.
- **Webhooks**: HMAC-SHA256 over `<timestamp>.<raw-body>` with timing-safe
  comparison, configurable replay window (300 s), per-IP ingest rate limit and
  a MongoDB `WebhookEvent` idempotency ledger (duplicate body → 409).
- **Secrets at rest**: integration secrets and sensitive settings are encrypted
  with AES-256-GCM using `APP_ENCRYPTION_KEY`; the API returns only
  `secretPresence` booleans, never secret values.
- **Rate limits**: global 600 req/min; auth 20 per 15 min; ingest 240/min; AI
  20/min; remediation 10/min; writes 120/min.
- **Headers / transport**: Helmet security headers, disabled `x-powered-by`
  and ETag, CORS restricted to configured origins, 2 MB body cap. The nginx
  layer repeats CSP, `X-Frame-Options: DENY`, `Referrer-Policy`,
  `Permissions-Policy` and `X-Content-Type-Options: nosniff` on the SPA shell
  and static assets (nginx does not inherit `add_header` into locations that
  declare their own headers). All host-exposed traffic terminates TLS at the
  `tls-gateway` Caddy container with the lab PKI; see **Private PKI and TLS
  edge** below.
- **Audit**: every material action (auth, user management, integration
  changes/tests, ingest, retries, assessments, hunts, triage, AI analyses,
  remediation decisions/executions/verification, settings) is written to an
  append-only `auditlogs` collection with a SHA-256 hash chain. Secrets are
  redacted before hashing. `GET /api/v1/audit/verify` recomputes the chain and
  reports `valid`, `checked` and the first broken entry if any. Note that
  `audit:read` is admin-only; `verify` is visible there.
- **Synthetic events**: `POST /api/v1/ingest/test/:source` requires the
  `test:events` permission and `BABUSHKA_ALLOW_TEST_EVENTS=true`; otherwise it
  returns 403.
- **Remediation**: disabled by default, separate validation, frozen script
  hash, allowlist, host-key verification, restricted identity and
  post-execution reassessment — see [Remediation security](REMEDIATION_SECURITY.md).
- **LLM safety**: evidence is wrapped and marked untrusted, size bounded,
  redacted, scanned for prompt-injection signals, and the model has no tools.
  Responses must parse as strict JSON and satisfy the task's Zod schema;
  invalid output is stored as a failed analysis and never acted on.
- **Container hardening**: `babushka-api` and `babushka-web` run read-only with
  tmpfs, `cap_drop: [ALL]` on the API, `no-new-privileges`, healthchecks.
  `tls-gateway` runs read-only with tmpfs `/config` and `/data`,
  `no-new-privileges`, `cap_drop: [ALL]` and only `NET_BIND_SERVICE` +
  `DAC_READ_SEARCH` (the latter to read host-owned `0700` private key files),
  `admin off`, `persist_config off`, `auto_https off`, and a 128 MB memory cap.
  Backing containers publish no host ports; only `tls-gateway` binds the ten
  host-facing ports (8610 on all interfaces, the other nine on `127.0.0.1`).
  MongoDB, Wazuh manager/indexer and Tracecat internal services remain
  unpublished.

## Private PKI and TLS edge

```mermaid
flowchart LR
  subgraph PKI["Private PKI (gateway/certs, gitignored)"]
    ROOT[Root CA<br/>RSA 4096 / SHA-256 / 10 years]
    INT[Issuing CA<br/>RSA 3072 / SHA-256 / 5 years<br/>pathlen:0]
    LEAF[Per-service leaf certs<br/>RSA 2048 / 397 days<br/>SAN localhost, tls-gateway, 127.0.0.1, ::1 + aliases]
    ROOT --> INT --> LEAF
  end
  B[Browser / curl<br/>trusts Root CA only] -->|HTTPS TLS 1.3 + HSTS| GW[tls-gateway<br/>Caddy :8610-8889]
  API[babushka-api + forwarder<br/>NODE_EXTRA_CA_CERTS] -->|HTTPS internal :5500/:9200/:9010/:11434| GWI[tls-gateway<br/>soc network only]
  GW -->|leaf cert + SNI| SVC[Backing services on private soc bridge]
  GWI --> SVC
```

- **Hierarchy**: offline-style Root CA (`gateway/certs/root-ca.crt`) signs a
  constrained Issuing CA (`pathlen:0`, `keyUsage` keyCertSign/cRLSign), which
  signs ten service leaf certificates for `babushka`, `wazuh`, `thehive`,
  `cortex`, `shuffle`, `tracecat`, `taxii`, `velociraptor`, `ollama` and
  `dfir`. Leaf SANs include `localhost`, `tls-gateway`, `127.0.0.1`, `::1`
  and the service aliases so both browser and container-internal names verify.
- **Key handling**: private keys never leave `gateway/certs/` (mode `0700`
  directory, `0600` keys). The API and Suricata forwarder mount only the public
  `ca-bundle.pem` read-only and use `NODE_EXTRA_CA_CERTS`; the gateway
  container mounts `gateway/certs` read-only. Only the Root CA needs to be
  imported into client/browser trust stores (`scripts/tls/trust-root-ca.ps1`
  uses `certutil -user -addstore`, non-interactive).
- **Edge behavior**: every host-exposed site block rejects plain HTTP (Caddy
  returns 400 on the HTTPS-only ports) and sends HSTS
  (`Strict-Transport-Security: max-age=31536000`); the gateway disables Caddy's admin
  API (`admin off`) and automatic HTTPS/config persistence. Caddy trusts
  forwarded headers only from the `soc` bridge (`172.30.46.0/24`) and loopback.
- **Internal integration TLS**: the Babushka API connects to
  `https://tls-gateway:{5500,9200,9000,9001,5001,8510,8620,8889,9010,11434}`
  with `verifyTls: true` for the stored integrations (`WAZUH_VERIFY_TLS=true`
  in `.env`). The gateway verifies Wazuh dashboard/indexer upstreams against
  the existing `wazuh-certs` root CA with SNI; Wazuh manager's API presents a
  self-signed `CN=wazuh.com` certificate so that upstream uses skip-verify
  inside the private bridge. Tracecat traffic enters its own internal Caddy
  with `X-Forwarded-Proto https` forced, and Shuffle's UI nginx rewrites its
  baked `http://localhost:5001` API base to `https://localhost:5001`.
- **Verification**: `node scripts/tls/verify-tls.mjs` validates every leaf
  against the Root CA, checks TLS 1.3/1.2 and cipher, HSTS presence, expected
  HTTP status and plain-HTTP rejection; `scripts/tls/apply-tls-integrations.mjs`
  migrates stored integration URLs/secrets to HTTPS and runs **Test all**.
  Live results: all 10 host endpoints pass with TLS 1.3
  (`TLS_AES_128_GCM_SHA256`), HSTS and plain-HTTP 400; integration test-all
  reports 9/12 connected (3 expected `configuration_incomplete`: executor,
  Lynis, OpenSCAP).
- **Rotation**: run `scripts/tls/generate-pki.ps1 -LeavesOnly` (or
  `generate-pki.sh --leaves-only`) before leaf expiry (397 days), then reload
  `tls-gateway` (`docker compose restart tls-gateway`); the API trusts the CA
  bundle, so leaf-only rotation does not require container recreation. Use
  `--force`/`-Force` to regenerate the Root/Issuing CAs and re-import the new
  Root CA into clients. `gateway/certs/manifest.txt` records serials, expiry
  and SANs (SHA-256 fingerprints).

## Honest boundaries

- The lab `.env` contains generated throwaway secrets. Never reuse this `.env`
  or the lab PKI outside the lab; the Root CA private key is stored in the
  gitignored `gateway/certs/` directory on the developer workstation and is not
  HSM-protected.
- **Residual plain-HTTP hops**: TLS is enforced on every host-exposed surface
  and on the Babushka API's calls to the gateway's internal listeners. Some
  container-to-container links inside the private `soc` bridge remain HTTP:
  Shuffle worker/orborus → `shuffle-backend:5001`, Shuffle worker →
  `babushka-api:8080` prevention callback, Wazuh integrator → Babushka ingest,
  and Wazuh/Tracecat/Ollama container-internal links. Those hops never leave
  the isolated Docker bridge; full service-mesh mTLS is out of scope for an
  8 GiB lab VM and is not claimed.
- The gateway-to-host Ollama hop (`tls-gateway` → `http://host.docker.internal:11434`)
  stays HTTP on the host loopback because the local Ollama install does not
  serve TLS; the API-to-gateway segment is HTTPS. The gateway rewrites `Host` to
  `host.docker.internal:11434` because Ollama rejects unknown Host headers.
- Windows Schannel (`curl.exe`, Edge) does not perform CRL/OCSP revocation
  checks for this private CA by default. `verify-tls.mjs` (Node/OpenSSL) does
  chain validation; `curl.exe` needs `--ssl-no-revoke` in addition to
  `--cacert gateway\\certs\\root-ca.crt`. No CRL/OCSP responder is deployed.
- The SPA is compiled to static assets; the access token is never exposed to
  JavaScript (session is an HttpOnly cookie).
- The login route does not itself apply the `Origin` allowlist check; it relies
  on JSON content type, `SameSite=Lax`/`Secure` cookies and restricted CORS
  (pre-flight). Logout and every state-changing authenticated route are
  CSRF-protected.
- Threat intelligence and external case-management integrations are inactive
  until configured; their state shows as disconnected/configuration incomplete.

## Dependency note

`npm audit` in `frontend/` reports 2 advisories (1 moderate, 1 high) in the
build toolchain at the time of writing; review and update before any exposure
beyond the lab.
