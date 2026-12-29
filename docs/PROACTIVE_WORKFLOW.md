# Proactive workflow

Pipeline: **assess, hunt, correlate, analyze, prepare remediation, validate,
approve, execute, reassess**.

```mermaid
flowchart LR
  A[Assets sync<br/>Wazuh agents + inventory] --> B[Assessment run<br/>Wazuh CVE / SCA]
  A --> C[Hunt run<br/>8 scenarios over Wazuh indexer]
  D[Threat intel<br/>OTX / TAXII] --> B
  D --> C
  B --> E[(Findings)]
  C --> F[(Hunting results)]
  F -->|escalate| E
  E --> G[Dolphin analysis<br/>dolphin3:latest]
  F --> G
  G --> H[Remediation draft]
  H --> I[Independent validator]
  I -->|passed| J[Human approval]
  J --> K[Operator executes]
  K --> L[Reassess / verify]
  L -->|observed state changed| M[verified_resolved]
  L -->|not confirmed| N[verification_required]
```

## Assets and inventory

`POST /api/v1/assets/sync` pulls Wazuh agents and inventory and upserts asset
records (hostname, IP, OS, agent status/version, criticality/environment tags,
inventory snapshot). `POST /api/v1/assets/:id/refresh-inventory` updates one
asset. Agents that never connected or are disconnected are counted honestly in
`/assets/summary`.

## Assessment

`POST /api/v1/assessments/run` (`assessments:run`) queues an assessment with an
optional source list and asset scope. Sources are listed by
`GET /api/v1/assessments/sources`:

| Source | Dependency | Notes |
| --- | --- | --- |
| `wazuh-vulnerability` | Wazuh | Wazuh vulnerability-detection is **disabled** in this lab; the run records the source as unavailable rather than inventing CVE findings. |
| `wazuh-sca` | Wazuh | Security Configuration Assessment checks from agents become findings with benchmark/control references. |
| `lynis` | Executor + `LYNIS_ENABLED=true` | Host audit over the restricted adapter; disabled by default. |
| `openscap` | Executor + `OPENSCAP_ENABLED=true` | XCCDF baseline evaluation; disabled by default. |

Findings are deduplicated by asset + source + control/CVE/fingerprint, keep
evidence and timestamps, and are updated or resolved only from observed
assessment output. Assessment runs store per-source errors and stats
(`findingsCreated`, `findingsUpdated`, `findingsResolved`, `assetsScanned`,
`assetsFailed`).

## Threat hunting

Hunting queries the Wazuh indexer (`WAZUH_INDEXER_URL`, credentials from the
Wazuh integration) over a bounded window (default 24 h, max 720 h) using eight
built-in scenarios (`GET /api/v1/hunting/scenarios`):

1. `auth-failure-spike` — authentication failure spike.
2. `auth-success-after-failures` — successful login after failures.
3. `new-user-or-group` — account or group creation.
4. `sudo-anomaly` — sudo command anomaly.
5. `fim-critical-paths` — FIM on critical paths.
6. `web-attack-surge` — web attack surge.
7. `c2-alerts` — command-and-control signals.
8. `intel-hash-match` — threat-intel hash match in alert data.

`POST /api/v1/hunting/run` (`hunting:run`) starts a campaign; results are
classified as `observation`, `anomaly`, `suspicious_activity`,
`potential_threat` or `confirmed_incident` with confidence, evidence, query,
observables and intel matches. `confirmed_incident` requires sufficient
evidence; analysts triage with `POST /api/v1/hunting/results/:id/triage`
(`hunting:triage`) and can escalate results into findings. Missing indexer
configuration or connectivity fails the campaign honestly rather than
returning empty synthetic results.

## Correlation and AI analysis

- Threat intel (OTX/TAXII) is normalized to indicators and matched against
  observables (`POST /api/v1/intel/lookup`); expired indicators are flagged.
  In this lab the store is populated by the local TAXII 2.1 sidecar (305
  indicators synced), and alert processing adds the local matches plus an OTX
  public lookup as external context.
- `POST /api/v1/ai/findings/:id/analyze`, `POST /api/v1/hunting/results/:id/analyze`
  and the page buttons run the local Dolphin model (`dolphin3:latest` through
  Ollama) with strict JSON output validated by Zod. Prompt-injection signals in
  evidence are recorded and never acted upon.

## Tracecat orchestration

Tracecat reaches Babushka through `/api/v1/orchestration/*` with
`X-Service-Token: $BABUSHKA_SERVICE_TOKEN`. It can start assessments, hunts and
intel sync, request AI remediation proposals, read status/results and update
workflow execution state. Those routes never expose an approval or execution
decision; Tracecat cannot approve or execute remediation.

## Remediation loop

`POST /api/v1/remediation/proposals/ai` asks Dolphin for a remediation draft
for a finding; `POST /api/v1/remediation/proposals` accepts a manual proposal.
The proposal's script is validated independently before approval, and the hash
of the approved script is frozen at approval time. After a human approves
(`remediation:approve`) and an operator executes (`remediation:execute`), the
proposal enters `verification_required`; only a reassessment that observes the
expected state moves the finding to resolved (`verified_resolved`). See
[Remediation security](REMEDIATION_SECURITY.md).

## Scheduling

`schedulerService` registers cron jobs in MongoDB using the configured
timezone (`BABUSHKA_SCHEDULER_TIMEZONE`, default UTC):

| Job | Default expression | Env override |
| --- | --- | --- |
| `assessment` | `0 3 * * *` | `BABUSHKA_ASSESSMENT_CRON` |
| `hunting` | `0 */6 * * *` | `BABUSHKA_HUNTING_CRON` |
| `intel-sync` | `*/30 * * * *` | `BABUSHKA_INTEL_SYNC_CRON` |
| `integration-health` | `*/5 * * * *` | `BABUSHKA_INTEGRATION_HEALTH_CRON` |
| `retention` | `30 4 * * *` | fixed |

Jobs can also be triggered with `POST /api/v1/operations/jobs/:name/run`
(admin). `GET /api/v1/operations/status` reports scheduler and worker state.
