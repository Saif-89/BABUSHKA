# EDR and DFIR (Velociraptor)

Babushka exposes Velociraptor as its endpoint sensor inventory (EDR view) and
as the DFIR collection engine used by Decision Desk investigations. The
backend never sends raw VQL: it talks to a small allow-listed wrapper
(`dfir/server.mjs`, Compose service `dfir`) that shells out to the
Velociraptor CLI with a server-generated API client config.

```mermaid
flowchart LR
  subgraph Endpoints["Lab endpoints (soc network)"]
    DB[srv-db01<br/>agent C.5a12534e7d8ea69c]
    WS[ws-042<br/>agent C.d9cecd7505c32ccc]
  end
  subgraph Velox["Velociraptor 0.76.3"]
    VS[velociraptor server<br/>GUI 127.0.0.1:8889]
  end
  subgraph DFIR["dfir wrapper (tp6-dfir-1)"]
    API[DFIR HTTP API :9010<br/>Bearer DFIR_TOKEN]
    AL[Allow-listed artifacts<br/>fixed VQL queries only]
  end
  subgraph Babushka["Babushka API"]
    DC[DfirClient]
    RO[GET /api/v1/dfir/*<br/>dfir:read]
    CO[POST /dfir/clients/:id/collect<br/>dfir:collect]
    INV[decisionService.investigateDfir]
  end
  DB -->|mTLS gRPC| VS
  WS -->|mTLS gRPC| VS
  API -->|velociraptor --api_config query| VS
  AL --> API
  DC -->|Bearer token| API
  RO --> DC
  CO --> DC
  INV --> DC
```

## Components

| Component | Container | Address | Purpose |
| --- | --- | --- | --- |
| Velociraptor server | `tp6-velociraptor-1` | GUI `https://localhost:8889` via `tls-gateway` | stores clients, flows and collected artifacts |
| DFIR wrapper | `tp6-dfir-1` | `https://tls-gateway:9010` from the API; `http://dfir:9010` private upstream | authenticated, allow-listed HTTP surface over the Velociraptor CLI; persists collection requests in `/velociraptor/dfir-collections.json` |
| Backend integration | inside `babushka-api` | key `dfir` | `DfirClient` (`backend/src/integrations/dfir.ts`), routes in `backend/src/routes/dfir.ts` |

The wrapper refuses to start when `DFIR_TOKEN` is empty (fail closed). Env:
`DFIR_TOKEN`, `PORT` (9010), `VELOX_BIN` (`/usr/local/bin/velociraptor`),
`VELOX_API_CONFIG` (`/velociraptor/api.config.yaml`), `DFIR_DATA_FILE`
(`/velociraptor/dfir-collections.json`). The integration is configured with
`DFIR_URL=https://tls-gateway:9010` (TLS verified against the lab Root CA) and
`DFIR_TOKEN` (settings/secrets can also be saved from
**Integrations → Velociraptor DFIR / EDR**, admin only).

## DFIR wrapper API

| Method | Path | Notes |
| --- | --- | --- |
| GET | `/healthz` | wrapper status and whether Velociraptor is reachable |
| GET | `/clients` | live Velociraptor clients (`id`, `hostname`, `fqdn`, `ip`, `system`, `release`, `labels`, `agentVersion`, `firstSeenAt`, `lastSeenAt`, ...) |
| GET | `/artifacts` | the allow-listed artifacts |
| GET | `/flows?clientId=C...` | flows for one client (validated client ID) |
| GET | `/collections` | collection requests, reconciled against live flows |
| POST | `/collect` | `{ clientId, artifact, waitMs?, reason?, requestedBy? }`; artifact must be in the allow-list |
| GET | `/collections/:id/results` | rows for one collection (`limit`, default 500) |

### Allow-listed artifacts

`Generic.Client.Info` (host profile), `Linux.Sys.Users`, `Linux.Sys.Groups`,
`Linux.Sys.Pslist`, `Linux.Network.Netstat`, `Linux.Sys.Crontab`,
`Linux.Sys.Services`, `Linux.Sys.LastUserLogin`, `Linux.Sys.BashHistory`,
`Linux.Sys.SUID`, `Linux.Users.InteractiveUsers`, `Linux.Users.RootUsers`.
Anything else returns `400 artifact is not in the DFIR allow-list`. Client IDs
must match `C.[A-Za-z0-9]{6,32}` and flow IDs `F.[A-Za-z0-9]{6,32}`.

### Collection state reconciliation

A collection request is stored locally as `queued` when created. Non-terminal
collections are reconciled against Velociraptor live flows on both
`GET /collections` and `GET /collections/:id/results`: `refreshCollectionStates()`
looks up the flow in `flows(client_id=...)`, and persists `state`,
`updatedAt` and `totalCollectedRows` when the flow is `FINISHED` (or another
terminal state). That is why a collection created while its flow was still
`RUNNING` shows `0 rows` immediately and real rows once the flow finishes and
the list or results are fetched again.

### Source-aware results

`fetchResults()` reads `artifacts_with_results` for the flow
(`flows(client_id=...) WHERE session_id=...`) and queries each named source
explicitly with `flow_results(..., artifact, source)`. Multi-source artifacts
such as `Generic.Client.Info` return **0 rows** unless the source is passed
(`BasicInformation`, `LinuxInfo`, `DetailedInfo`); single-source artifacts such
as `Linux.Sys.Pslist` work with the same code path. Results are returned with
the reconciled collection metadata and `rowCount`.

## Babushka DFIR API

| Method | Path | Permission | Notes |
| --- | --- | --- | --- |
| GET | `/api/v1/dfir/overview` | `dfir:read` | integration state, clients, up to 50 collections, artifacts, asset `coverage`, recent network/malware/web/brute-force alerts and recent decisions |
| GET | `/api/v1/dfir/clients` | `dfir:read` | `{ clients }` |
| GET | `/api/v1/dfir/artifacts` | `dfir:read` | `{ artifacts }` |
| GET | `/api/v1/dfir/collections` | `dfir:read` | `{ collections }` (reconciled) |
| GET | `/api/v1/dfir/clients/:clientId/flows` | `dfir:read` | `{ flows }` |
| POST | `/api/v1/dfir/clients/:clientId/collect` | `dfir:collect` | `{ artifact, reason, waitMs? (1000..60000) }` → `201 { collection, results, rowCount }`; audited as `dfir.collection_requested` |
| GET | `/api/v1/dfir/collections/:id/results` | `dfir:read` | reconciled collection + `rows` + `rowCount` |

Requesting a collection requires `reason` (3–500 chars) and the artifact must
be in the wrapper allow-list. Analyzer/collect failures return `503
Velociraptor DFIR` and record an integration error.

There are no `/api/v1/edr/*` routes. The EDR page in the SPA is powered by
`/api/v1/dfir/*`.

## Coverage

`GET /api/v1/dfir/overview` builds one coverage row per asset in inventory:

- `velociraptorClientId` — the most recently seen Velociraptor client whose
  `hostname` equals the asset hostname or whose `fqdn` starts with
  `<hostname>.` (most-recent-first sort, so a historical duplicate client does
  not hide the live one);
- `velociraptorLastSeenAt`, `velociraptorOnline` — online means last seen
  within 5 minutes;
- `edrCovered` — a matching client exists (even if offline);
- `wazuhAgent`, `wazuhStatus` — from asset inventory.

The EDR page's **live coverage** counts assets that are EDR-covered, online
and have an `active` Wazuh agent. Current lab state: **3/3 assets covered**
(`wazuh.manager` `C.53423dcda07da5a0`, `ws-042` `C.d9cecd7505c32ccc`,
`srv-db01` `C.5a12534e7d8ea69c`), 5 clients (3 online, 2 offline historical
enrolments `C.5122b9bb5d3cb283` and `C.156860128bbbda0c`), 20 collections
(16 `FINISHED`; 4 historical collections remain `RUNNING` against offline
client `C.5122b9bb5d3cb283` and are shown as awaiting a client), 12 allow-listed
artifacts. Wazuh agents `000`, `004` and `005` are all active.

## Decision Desk investigation

`investigateDfir()` (`backend/src/services/decisionService.ts`) runs as step 4
of `POST /api/v1/decisions/:id/investigate`:

1. Pick the target Velociraptor client: the most recently seen client matching
   the decision's `targetHostname` (hostname or FQDN prefix) or `targetIp`.
   No match → step `skipped` with an explanatory detail.
2. Collect `Generic.Client.Info` and `Linux.Sys.Pslist` sequentially with
   `waitMs: 15000`.
3. After each collection, keep polling the reconciled collection for up to a
   further 30 s (every 3 s) until it reaches `FINISHED`, reading results live.
   Only `FINISHED` counts as completed. If a flow is still `RUNNING` when the
   window closes, the collection is recorded with its state and `0 rows` —
   never as finished.
4. Step status: `ok` when all collections are `FINISHED`, `partial` when some
   are, `failed` when none are. Detail text reports e.g.
   `2/2 Velociraptor collection(s) completed on srv-db01 (C.5a12534e7d8ea69c)`.

Collections are stored on `decision.investigation.dfir.collections` (id,
flowId, artifact, state, rowCount, error) and rendered in the Decision Desk
investigation panel and in report section 6.4.

Verified run for `dec_2feaa02f-14c3-4f07-a722-119db42141c6` (latest
investigation, 2026-12-26 14:26:13Z → 14:26:24Z):

| Artifact | Collection | Flow | State | Rows |
| --- | --- | --- | --- | --- |
| `Generic.Client.Info` | `15b03e06fb4c42bb` | `F.DCNST1HIGCC3M` | `FINISHED` | 22 |
| `Linux.Sys.Pslist` | `d42fd8a1646f8ff9` | `F.DCNST2F3LK4OO` | `FINISHED` | 13 |

Earlier investigation evidence (`395b40dac3463c6c` / `F.DCNQV2LSO73D8` 22
rows and `f1af00dff0d10981` / `F.DCNQV3E6MJMF0` 10 rows) remains in the
collection ledger; report v9 records the latest run above.

## Endpoint agents in the lab

Velociraptor client installation is **baked into the images** and persisted
across container recreation:

- `endpoint/Dockerfile` takes the matching Velociraptor binary from the same
  `wlambert/velociraptor` server image (`/usr/local/bin/velociraptor`) and
  ships a template config at `/usr/local/share/velociraptor/client.config.yaml`.
- `endpoint/entrypoint.sh` creates `/etc/velociraptor`, installs the template
  config once if missing, and runs the client in a supervised background loop
  (restarting it every 5 s if it exits). Config/writeback and Wazuh
  `client.keys` live on per-endpoint named volumes (`ws-042-velox`,
  `srv-db01-velox`, and the Wazuh state volumes), so the Velociraptor client
  ID and Wazuh agent ID survive `docker compose up --force-recreate` and
  Docker Desktop restarts.
- `wazuh/manager/Dockerfile` and `wazuh/manager/velociraptor-run` do the same
  for the Wazuh manager container as an s6 service, with its config/writeback
  on `wazuh-manager-velox`. That is why `wazuh.manager` is now live-covered.
- Two historical offline clients (`C.5122b9bb5d3cb283`,
  `C.156860128bbbda0c`) remain in Velociraptor inventory with 4 queued
  collections (20 recorded: 4 awaiting a client, 16 closed). They are shown
  as offline in the clients table and do not affect coverage, because coverage
  uses the most recently seen client per asset.

## Deliberate boundaries

- Collection artifacts are Linux-focused allow-listed smoke/forensic sources;
  there is no memory capture, disk imaging or arbitrary VQL console.
- The wrapper's `waitMs` is capped at 60 s for API calls and the investigation
  uses 15 s plus up to 30 s of reconciled polling per artifact; a very slow
  flow may still finish after that window and then shows its rows in the
  results view or on the next investigation run.
- `velociraptorOnline` uses a 5-minute last-seen window; a client that is
  running but unable to reach the server for longer shows as offline while
  remaining `edrCovered`.
- Historical offline clients and their queued collections are kept for audit
  honesty rather than deleted.
