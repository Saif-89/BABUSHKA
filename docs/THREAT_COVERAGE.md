# Threat coverage and validation

Babushka is a **threat-informed SOC platform**: detections from Wazuh and Suricata are normalized, enriched, investigated and escalated through a human-controlled decision workflow. This page explains how the platform maps to current threat classes, how its performance is validated, and where the honest coverage boundaries are.

```mermaid
flowchart LR
  T["Threat telemetry<br/>Wazuh · Suricata · Fail2ban"] --> I["Signed ingest<br/>HMAC · replay window · idempotency"]
  I --> N["Normalize & deduplicate<br/>severity · observables · asset identity"]
  N --> E["Enrich & correlate<br/>OTX · TAXII/STIX · Cortex · TheHive"]
  E --> W["Orchestrate & triage<br/>Shuffle prevention checks · Tracecat"]
  W --> H["Human Decision Desk<br/>analyst → approver → operator"]
  H --> R["Approved response<br/>Wazuh active response"]
  R --> V["Verify with telemetry<br/>+ versioned incident report"]
  V --> A["Hash-chained audit trail"]
```

## 1. Threat-to-workflow coverage

| Threat class | Representative techniques | Telemetry and detection in Babushka | Workflow and guardrails |
| --- | --- | --- | --- |
| **Credential attacks** — brute force, password spraying, SSH abuse | T1110.001, T1110.003 | Wazuh SSH/PAM rules (`5760`, `5763`, tuned `5551`), local correlation rule, Suricata SSH scan/burst rule `sid:9000001`, Fail2ban ban webhook | Signed ingest → Shuffle eight-check advisory triage → Decision Desk → human approval → Wazuh `firewall-drop` with timed profile → indexer telemetry verification. No automatic block. |
| **Account and privilege abuse** | T1136.001 (local account), T1098 (account manipulation) | Wazuh local rule `100100` correlates new local account creation (`5902`) with sudo group addition (`2961`) within five minutes | High-severity alert enters the same triage/investigation pipeline; analyst reviews case and host context; containment requires approval. |
| **Reconnaissance and web exploitation** | T1046 (network service discovery), T1190 (exploit public-facing app), T1595 (active scanning) | Emerging Threats Open ruleset plus local Suricata rules, including `sid:9000002` for HTTP path traversal (`/etc/passwd`) | Forwarded over HTTPS with HMAC → normalization → threat-intel enrichment (OTX/TAXII) → case and decision workflow. |
| **Malware, C2 and exfiltration** | T1071 (application-layer C2), T1041 (exfiltration over C2), T1486 (data encrypted for impact) | Suricata network signatures and EVE telemetry, Wazuh endpoint/file-integrity/rootcheck signals, Velociraptor DFIR evidence | Detection and triage are rule- and telemetry-dependent. Babushka correlates, enriches, opens cases, collects DFIR evidence and documents human-approved firewall containment. It is an IDS + HIDS architecture, not an inline IPS or full EDR isolation product. |
| **Vulnerability exposure** | Known CVEs in installed packages and services | OSV.dev package inventory scans per asset; Wazuh inventory/package data; optional Wazuh vulnerability detection where supported | Vulnerabilities page records per-asset scan outcomes, open/resolved findings, severity and source guidance; skipped assets are shown explicitly. |
| **Misconfiguration and compliance drift** | Hardening baseline failures, weak settings, framework gaps | Live Wazuh SCA policy/check queries; optional Lynis and OpenSCAP through the restricted execution adapter | Compliance page reports fleet score, passed/failed/invalid checks and framework mappings; failed checks and missing sources are visible instead of hidden. |
| **Audit tampering and insider risk** | T1562 (impair defenses), unauthorized changes, missing approvals | Babushka audit service and decision/report history | Role-based access (`admin`, `analyst`, `operator`, `viewer`; 34 permissions), four-eyes approval, write-only secrets, SHA-256 hash-chained audit log and versioned reports. |
| **AI abuse and prompt injection** | Malicious text embedded in alerts/evidence; data exfiltration attempts through prompts | N/A — AI safety boundary | Evidence is redacted and bounded, wrapped as untrusted data, scanned for injection signals, sent to a tool-less model and validated against strict JSON schemas. The model cannot call tools, execute commands, approve decisions or silently create actions. |

## 2. Detection engineering choices

- **Correlate, then escalate.** Local Wazuh rule `100100` combines two individually weaker events into one high-signal alert. PAM rule `5551` is tuned down to avoid duplicate level-10 alerts while rule `5763` remains the primary escalation, keeping TheHive/Decision Desk queues clean.
- **Signed, idempotent ingest.** Alert payloads carry HMAC-SHA256 signatures, timestamp replay windows and idempotency keys. Replayed bytes return `409`; the Suricata forwarder counts those as delivered duplicates rather than creating duplicate alerts.
- **Bounded workers.** The Suricata forwarder reads `eve.json` in bounded chunks with a partial-line cap under a 96 MiB limit so large replays do not grow memory without bound.
- **Observables as first-class evidence.** Normalized IPs, users, hosts and hashes flow into local TAXII/OTX matching, Cortex jobs and DFIR context instead of being discarded at ingest.
- **Explicit unknowns.** Disconnected or incomplete integrations report `configuration_incomplete`; failed/skipped steps stay in timelines; telemetry verification is labelled as supporting evidence, not proof of containment.
- **Response with separation of duties.** The analyst who investigates cannot approve their own request; a different role approves and the operator executes. Every state transition is recorded.

## 3. Validated end-to-end scenario

The lab validation exercises one realistic chain from network detection to containment record:

1. **Detection** — a synthetic SSH scan/brute-force burst from `ws-042` (`172.30.46.42`) toward `srv-db01` (`172.30.46.10`) fires Suricata lab rule `sid:9000001` (and Wazuh SSH failure rules on the endpoint).
2. **Signed delivery** — the Suricata forwarder sends the alert over HTTPS with HMAC to the Babushka ingest endpoint; Wazuh events arrive through its signed integrator.
3. **Triage** — Shuffle's prevention workflow calls Babushka's idempotent prevention-check route, runs eight advisory checks (threat intel, reputation, asset context, correlation, etc.) and records a recommendation without blocking.
4. **Decision Desk** — a `PENDING` decision is opened for a human. Analyst investigation runs TheHive case creation, Cortex observable analysis (DShield lookup, IP geolocation), Velociraptor DFIR collections (`Generic.Client.Info`, `Linux.Sys.Pslist`) and threat-intel matching, all with step-level status.
5. **Human control** — analyst self-approval was rejected with HTTP `403`; an administrator approved with a recorded justification; an operator executed the containment.
6. **Response and verification** — Wazuh active response applied a timed `firewall-drop` for the source IP; Babushka verified the action through indexer telemetry and annotated the result with its evidence caveat.
7. **Record** — a versioned incident report captured the decision, investigation, approval, execution, timeline and evidence; the audit hash chain verified `valid: true`.

Reproducible verification commands and detailed results are maintained in [Testing](TESTING.md).

## 4. Performance evidence (lab)

These are measurements from the self-hosted lab (Docker Desktop, 8 GiB VM, synthetic scenario), not vendor comparisons or universal benchmarks.

| Dimension | Observed result | How it is checked |
| --- | --- | --- |
| Automated correctness | Backend TypeScript clean; **42 tests passed** across 6 files; frontend TypeScript + production build clean | `npm test`, `tsc --noEmit`, `vite build` |
| TLS edge | **10/10** host endpoints negotiate TLS 1.3, return HSTS and reject plain HTTP; chain, SAN and expiry valid | `node scripts/tls/verify-tls.mjs` |
| Integration health | **9/12 connected** over HTTPS with CA verification; 3 intentionally disabled until configured | `POST /api/v1/integrations/test-all` |
| Ingest resilience | 5 lab alerts delivered, 5 duplicate replays handled idempotently, 0 failures; flat memory during ~49 MB `eve.json` replay | Forwarder health endpoint + logs |
| Session/API security | Secure HttpOnly session + Secure CSRF cookie; CSRF-less write `403`, signed write `200`; CSP on SPA/static | HTTPS login/API check |
| Audit integrity | Hash chain `chainEnabled: true`, `valid: true` | `GET /api/v1/audit/verify` |
| End-to-end workflow | Detection → triage → investigation → approval → execution → verification → versioned report completed with failed/denied steps preserved | Decision timeline + report |

**What is not claimed:** these numbers do not establish universal detection rates, mean time to detect across arbitrary networks, or superiority over commercial platforms. They show that the architecture, security boundaries, integrations and human-control workflow operate end-to-end on real telemetry and real engines.

### Measuring performance in your environment

1. **Detection coverage** — load your own Wazuh/Suricata rules and replay representative traffic/attack telemetry; track true positives, false positives and rule gaps.
2. **Triage efficiency** — compare analyst time from alert to decision with and without advisory triage checks; measure how many low-value alerts are confidently closed as false positives.
3. **Containment loop** — measure detection-to-approval and approval-to-verified-response times, and verify containment with endpoint/network telemetry rather than trusting API responses.
4. **AI usefulness** — sample analyses against analyst ground truth; track hallucination/correction rates, schema failure rate, prompt-injection findings and latency per model.
5. **Posture trend** — run OSV/Wazuh SCA assessments over time and monitor open critical/high findings and failed controls.

Record your baselines and model/rule versions; never compare numbers from different telemetry scopes.

## 5. Coverage gaps and safe extension

- **Detection depth is rule-dependent.** Suricata signatures, Wazuh decoders/rules and endpoint telemetry determine what is seen. Tune rules for your environment and add use cases rather than assuming built-in coverage.
- **Response is intentionally narrow.** The working containment path is a timed Wazuh firewall drop for a source IP. Broader host isolation/EDR actions are not enabled by default and should only be added with explicit validation and rollback.
- **Vulnerability data sources vary by platform.** OSV covers mapped ecosystems; assets without an OSV mapping are reported as skipped. Enable Wazuh vulnerability detection where the platform supports it.
- **Optional tools stay optional.** Lynis, OpenSCAP and the execution adapter remain disabled unless configured with target allowlists, host-key verification and execution identity.
- **Threat feeds are not automatic.** OTX public lookup works unauthenticated; subscribed pulse sync requires an API key. Local TAXII coverage depends on the indicators you load.
- **Transport boundaries are documented.** Every host-exposed surface is HTTPS via the TLS gateway; a small number of container-to-container hops inside the private Docker bridge remain HTTP (see [Security](SECURITY.md#honest-boundaries)). The Root CA is stored on the lab host rather than an HSM, and no CRL/OCSP responder is deployed.
