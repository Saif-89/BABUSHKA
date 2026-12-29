# Posture: vulnerabilities and compliance

Two Babushka pages present posture data gathered by the assessments pipeline
and by live Wazuh SCA queries. Both read stored/live evidence and show missing
sources explicitly instead of filling gaps.

```mermaid
flowchart LR
  subgraph Sources["Sources"]
    OSV[OSV.dev API<br/>installed package inventory]
    SCA[Wazuh manager API<br/>/sca/:agent/policies<br/>/sca/:agent/checks/:policy]
  end
  subgraph Pipeline["Assessments"]
    AS[assessmentService<br/>sources: osv, wazuh-sca, ...]
    F[(Finding collection)]
  end
  subgraph Pages["SPA pages"]
    VP[Vulnerabilities<br/>/vulnerabilities]
    CP[Compliance<br/>/compliance]
  end
  OSV --> AS --> F
  SCA --> AS --> F
  F -->|GET /api/v1/vulnerabilities| VP
  SCA -->|live GET /api/v1/compliance| CP
  SCA -->|live GET /api/v1/compliance/policy/:agentId/:policyId| CP
```

## Vulnerabilities

Sources: `GET /api/v1/vulnerabilities` (`findings:read`) lists findings with
`category: vulnerability` and `source` in `osv` / `wazuh-vulnerability`.
Filters: `severity`, `status`, `source`, `assetId`, `cve`, `search`, `page`,
`pageSize` (sorted by severity then most recent detection). The response adds
`summary`:

- `open` (`open`, `reopened`, `acknowledged`, `remediation_pending`) split by
  severity;
- `byStatus`, `bySource`, `byAsset`, `topItems` (most widespread open CVEs);
- `assets` with OS, last scan and open count;
- `lastDetectedAt`;
- `lastScan` — the most recent assessment that included source `osv`
  (`runId`, `status`, `startedAt`, `finishedAt`, `durationMs`, `sources`,
  per-asset `osv` outcomes and `errors`).

`POST /api/v1/vulnerabilities/scan` (`assessments:run`; body
`{ assetIds?: string[] }`) queues an OSV-only assessment (`202 { runId,
assessmentId, message }`) and audits `vulnerabilities.scan_requested`. The
**Run OSV scan** button on the page calls it.

### Wazuh vulnerability detection is off in this lab

`WAZUH_VULNERABILITY_DETECTION=false` (the integration's
`vulnerabilityDetection` setting is `false`). The assessment pipeline
therefore skips the Wazuh vulnerability-detection source and records a reason
instead of inventing CVEs; OSV.dev scanning of installed package inventory is
the source of the CVEs shown. The Vulnerabilities page states this explicitly
and the **Last OSV scan** card lists per-asset outcomes, including assets that
were skipped (for example a container without a package inventory) and any
errors.

### Verified lab state

- 40 open vulnerabilities (medium 38, low 2), 16 resolved; source `osv` only.
- 20 open findings each on `ws-042` and `srv-db01`.
- Detail modal (`VulnerabilityDetailModal`) shows the finding's CVE, package,
  installed/fixed versions, severity, status and detection timestamps.

## Compliance (Wazuh SCA)

Compliance is **live** from the Wazuh manager API; it is not stored in Mongo.
`GET /api/v1/compliance` (`findings:read`) queries `scaPolicies(agentId)` for
every asset with a Wazuh agent (up to 3 concurrent workers) and returns:

- `integration` — Wazuh enabled/configured state and last check;
- `assets[]` — per asset: `policies[]` (each with `policyId`, `name`,
  `pass`, `fail`, `invalid`, `total`, `score`, `startScan`, `endScan`),
  aggregated `pass`/`fail`/`invalid`/`total`, `score`, `error?`,
  `openBaselineFindings` (open or reopened `wazuh-sca` baseline findings);
- `summary` — `assets`, `assetsWithPolicies`, `assetsWithErrors`, `policies`,
  `totalChecks`, `passed`, `failed`, `invalid`, `weightedScore`,
  `openBaselineFindings`;
- `lastBaseline` — the most recent assessment that included `wazuh-sca`.

`GET /api/v1/compliance/policy/:agentId/:policyId` (`findings:read`) returns
the policy metadata, every check for the policy, the score, `frameworks`,
`failed`, `invalid` and linked `findings`:

- **Checks** come from `GET /sca/:agentId/checks/:policyId`. Raw Wazuh items
  are flat (`id`, `title`, `result`, `compliance`, `description`, ...), not
  nested under `check`. Results are normalised: `passed`, `failed` and raw
  `"not applicable"` → `invalid` (previously it fell through to `unknown`).
- **Frameworks** are built from each check's `compliance` array of
  `{ key, value }` entries: the `key` strings are mapped and deduplicated per
  check, so the modal shows real framework names (`cis`, `mitre_techniques`,
  ...) instead of `[object Object]`. Each framework row shows passed / failed /
  total checks.
- **Score** = `passed / (passed + failed) * 100`, rounded to one decimal;
  `invalid` checks are excluded from the score denominator. The policy score
  comes from Wazuh's summary (`pass`/`fail`/`invalid`/`total_checks`/`score`),
  and the overview's `weightedScore` is the same pass/(pass+fail) ratio over
  all policies. `invalid` checks are displayed but never counted as passed.
- **Linked findings** are `wazuh-sca` findings for the asset with
  `controlRef = policyId`, newest first (max 500).

The Compliance page shows the overview tiles and per-asset table, and a
**View checks** modal per policy with tabs **Failed checks** and **Invalid
checks** (counts in the tab labels), the framework table and the linked
findings. The modal and the API are consistent: a policy with
`{ total: 279, passed: 96, failed: 94, invalid: 89, score: 50.5 }` shows
94 failed and 89 invalid checks and 12 frameworks.

### Verified lab state (2026-12-26)

| Scope | Passed | Failed | Invalid | Total | Score |
| --- | --- | --- | --- | --- | --- |
| Policy `cis_ubuntu24-04` on agent `005` | 96 | 94 | 89 | 279 | 50.5 |
| All assets (3 assets, 3 policies) | 242 | 234 | 265 | 741 | 50.8 |

Asset scores: `srv-db01` 50.5, `wazuh.manager` 51, `ws-042` 51.1. Open
baseline findings from the last `wazuh-sca` assessment: 9.

## Deliberate boundaries

- SCA results are whatever the Wazuh agent's loaded policy reports; checks
  marked "not applicable" by Wazuh are counted as `invalid`, not as failures.
- Compliance overview requires Wazuh to be enabled and reachable; when it is
  not, the route returns `connected: false` with an explicit error and no
  numbers.
- The Vulnerabilities page only knows about sources that actually ran. With
  Wazuh vulnerability detection disabled, it does not claim coverage from it.
- The OSV scan depends on outbound access to `api.osv.dev`; a scan without
  network records errors per asset and does not produce fabricated findings.
