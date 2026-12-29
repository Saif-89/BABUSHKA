# Threat intelligence

## Pipeline

```mermaid
flowchart LR
  F[Feodo Tracker + OpenPhish feeds] --> TX[Local TAXII 2.1 sidecar<br/>bearer protected]
  OTX[AlienVault OTX<br/>public lookup or API key] -->|external check| ALERT
  TX -->|sync + STIX normalize| STORE[(intel_indicators)]
  STORE -->|enrichment matches| ALERT[Alert processing]
  STORE -->|hash lookup| HUNT[Threat hunting]
  STORE -->|CVE / observable lookup| ASSESS[Assessment + Dolphin analysis]
  ALERT --> AUI[Alert detail: matches + external checks]
```

## Sources

- **AlienVault OTX** (`otx`, `OTX_BASE_URL=https://otx.alienvault.com/api/v1`)
  has two modes selected by `OTX_API_KEY`:
  - **Public lookup (no key):** the integration test and
    `POST /api/v1/intel/external-check` call OTX's unauthenticated indicator
    lookup endpoints for up to 10 observables (`ipv4`, `domain`, ...). Results
    are context only (pulse count, pulse names, tags), never a verdict. The
    integration reports `connected` in this mode, and alert enrichment uses it
    for external checks. Subscribed pulse sync is unavailable: `POST
    /api/v1/intel/sync/otx` returns `409` with an explicit message and writes
    no sync history entry.
  - **Authenticated (`OTX_API_KEY` set):** `POST /api/v1/intel/sync/otx` pulls
    subscribed pulses (`/pulses/subscribed`) with bounded pagination
    (`maxPages`, default 5) and normalizes their indicators. The key can be
    saved on **Integrations → AlienVault OTX** (encrypted at rest) or via
    `OTX_API_KEY`.
- **TAXII 2.x / STIX** (`taxii`): discovery of API roots/collections,
  incremental object retrieval (`added_after` + `next` pagination) and STIX 2.x
  indicator normalization using `TAXII_URL` or `TAXII_API_ROOT`,
  `TAXII_COLLECTION_ID`, optional basic-auth username/password or bearer token,
  and TLS verification toggle. In this lab it points at the local TAXII 2.1
  sidecar below.

## Local TAXII 2.1 sidecar

- Compose service `taxii` (`babushka-taxii:2.1`, read-only container on the
  `soc` network): `http://taxii:9000` internal upstream;
  `https://tls-gateway:8620` in-network and `https://localhost:8620` on the
  host (`TAXII_PORT`) through the TLS edge gateway. Source lives in `./taxii`.
- Serves one collection (`TAXII_COLLECTION_ID`, default
  `babushka-public-intel`; title "Babushka public threat intelligence") behind
  bearer authentication (`Authorization: Bearer $TAXII_TOKEN`). An empty
  `TAXII_TOKEN` makes the container exit at startup (fail closed).
- Refreshes every `TAXII_REFRESH_SECONDS` (default 3600) from two public
  feeds: abuse.ch Feodo Tracker JSON (`TAXII_FEODO_URL`, IP blocklist) and
  OpenPhish (`TAXII_OPENPHISH_URL`, URL list). Each entry becomes a STIX 2.1
  `indicator` with a STIX pattern (`[ipv4-addr:value = '...']` or
  `[url:value = '...']`), confidence, tags, validity dates and the feed as
  `external_references`. If a feed is unreachable, the last successful
  snapshot for that feed is kept and the error is reported by `/healthz`;
  nothing is invented.
- Routes: `GET /healthz` (counts and last refresh, unauthenticated for the
  container healthcheck); discovery at `/api/v1/` and `/api/v1/collections/`;
  objects at `/api/v1/collections/:id/objects/?limit=&added_after=&next=`.
  Every data route requires the bearer token and is read-only (`POST`/`DELETE`
  are rejected).
- Live result in this lab: the first sync fetched **305 indicators** (5 Feodo
  IPv4 C2 addresses, 300 OpenPhish URLs), normalized 305, skipped 0, with no
  errors. A following incremental sync fetched 0 new objects.

## Normalization

Indicators are validated, normalized by type (`ipv4`, `ipv6`, `domain`, `url`,
`sha256`, `sha1`, `md5`, `email`, `cve`), deduplicated, attributed to their
source and expiry-aware. Each indicator stores its source, confidence, tags,
valid-from/until timestamps, and review state. Expired indicators are matched
only when explicitly requested and are flagged `expired` in match results.

Stored indicators live in MongoDB (`intel_indicators`) and are visible at
**Threat Intelligence** (`GET /api/v1/intel`, `/intel/stats`,
`/intel/sync/history`). `PATCH /api/v1/intel/:indicatorId` allows an analyst to
review or revoke an indicator.

## Correlation and matching

Matching happens in three places:

1. **Alert enrichment (reactive pipeline):** when the worker processes an
   alert it looks up its observables against the local indicator store
   (`enrichment.matches`, with indicator ID, type, value, source, confidence,
   expiry flag and tags such as `feodo-tracker`/`openphish`). When OTX is
   enabled it also performs an external lookup (`enrichment.externalChecks`,
   with provider, indicator, `found`/`not_found`/`error`, summary and
   timestamp). Both are stored on the alert and shown on the alert detail page;
   enrichment failures are recorded in `enrichment.errors` and never invented
   as matches. In the lab, a synthetic alert with source IP `162.243.103.246`
   matched the TAXII indicator (`feodo-tracker`, `malware:emotet`,
   `botnet-c2`, confidence 50) and returned `found` with 50 OTX pulses.
2. **Assessment / AI analysis:** CVEs and observables from a finding or hunt
   result are looked up against the local indicator store
   (`POST /api/v1/intel/lookup` for lists of 1–200 observables).
3. **Hunting:** the `intel-hash-match` scenario searches Wazuh alert data for
   hashes present in the intelligence store and reports matches with
   confidence and source, flagging expired entries.

Matching intelligence is context for analysts: it raises confidence and adds
evidence but never authorizes blocking or destructive action on its own.

## Synchronization

- Manual: `POST /api/v1/intel/sync/otx|taxii` (`intel:sync`) with optional
  `{ maxPages }`. `otx` without an API key returns `409` with an explicit
  message; `taxii` syncs incrementally from the configured collection.
- Scheduled: `intel-sync` cron, default every 30 minutes
  (`BABUSHKA_INTEL_SYNC_CRON=*/30 * * * *`). It attempts each enabled source
  and reports each outcome in `lastSummary`, for example:
  `otx: failed (OTX pulse sync requires an OTX API key (OTX_API_KEY)...);
  taxii: 0 created, 0 updated, 0 errors`. It can also be run on demand with
  `POST /api/v1/operations/jobs/intel-sync/run`.
- Tracecat: `POST /api/v1/orchestration/intel/sync/:source` with the service
  token.

Sync history, errors and counts are available at `GET /api/v1/intel/sync/history`.
Credentials are encrypted at rest and never returned to the frontend.

## Configuration checklist

- TAXII (already configured in this lab): Compose service `taxii` plus `.env`
  `TAXII_TOKEN` (random 32-byte hex),
  `TAXII_URL=https://tls-gateway:8620`,
  `TAXII_API_ROOT=https://tls-gateway:8620/api/v1`,
  `TAXII_COLLECTION_ID=babushka-public-intel`, `TAXII_PORT=8620`. The same
  URL/root/collection/token are stored on the `taxii` integration
  (`PUT /api/v1/integrations/taxii`).
- OTX: `otx` is enabled in public mode. To add subscribed pulse sync, create an
  OTX account, copy its API key and save it on **Integrations → AlienVault
  OTX** (secret `apiKey`) or set `OTX_API_KEY` in `.env`, then test and run
  `POST /api/v1/intel/sync/otx`.
