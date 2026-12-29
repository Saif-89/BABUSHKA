# Remediation security

Remediation is **fail-closed**. The lab default is
`BABUSHKA_REMEDIATION_ENABLED=false` and `EXECUTOR_ADAPTER=disabled`: AI drafts
can be requested and scripts can be validated, but approval and execution are
refused until an operator deliberately enables them with reviewed targets and
credentials.

## Controls

- Execution disabled unless `BABUSHKA_REMEDIATION_ENABLED=true`.
- Independent validation before approval (`validationService`), never delegated
  to the model:
  - script size limit `BABUSHKA_REMEDIATION_MAX_SCRIPT_BYTES` (65536);
  - destructive-pattern rules (fork bombs, recursive delete of `/` or home,
    filesystem formatting, raw block-device writes, `chmod 777 /`, remote
    `curl | sh`, etc.) — blocking;
  - `bash -n` syntax check for bash scripts — blocking on failure;
  - `shellcheck -f json` static analysis (errors blocking, warnings advisory);
  - Ansible playbooks and config files are flagged as manually reviewed rather
    than auto-validated.
- If the validator host lacks `bash` or `shellcheck`, a bash proposal becomes
  `unverifiable` and is blocked unless `BABUSHKA_ALLOW_UNVALIDATED_SCRIPTS=true`
  (never enable outside a disposable lab). The API image ships both tools.
- Script SHA-256 and validation report are frozen at approval; execution
  refuses any script whose hash no longer matches.
- Target allowlist `BABUSHKA_REMEDIATION_TARGET_ALLOWLIST` (default
  `172.30.46.0/24`); arbitrary hosts or IPs outside the allowlist are rejected.
- Restricted execution identity (`EXECUTOR_SSH_USER`, optional `sudo -n`),
  command timeout `BABUSHKA_REMEDIATION_TIMEOUT_SEC`.
- SSH host-key verification: `BABUSHKA_REQUIRE_HOST_KEY_VERIFICATION=true` and
  `EXECUTOR_SSH_HOST_KEY_SHA256` (host=SHA256:fingerprint entries) must be
  configured; scripts are streamed over stdin, not copied as loose files.
- Separate permissions: `remediation:propose` (analyst), `remediation:approve`
  (analyst/admin) and `remediation:execute` (operator/admin). The operator who
  executes cannot substitute a different script.
- Every state change is written to the hash-chained audit log.
- Post-execution verification is mandatory before a finding is resolved.

## Proposal lifecycle

States (`PROPOSAL_STATUSES`):
`draft`, `validation_failed`, `pending_approval`, `approved`, `rejected`,
`modification_requested`, `deferred`, `accepted_risk`, `executing`,
`execution_failed`, `verification_required`, `verified_resolved`, `reopened`,
`cancelled`.

```mermaid
stateDiagram-v2
  [*] --> draft
  draft --> validation_failed: validation has blocking issues
  draft --> pending_approval: validation passed
  validation_failed --> draft: revised / revalidated
  pending_approval --> approved: human approve (remediation:approve)
  pending_approval --> rejected: human reject
  pending_approval --> modification_requested: request changes
  pending_approval --> deferred: defer
  pending_approval --> accepted_risk: accept risk
  approved --> executing: operator execute (remediation:execute)
  executing --> execution_failed: adapter / SSH / timeout failure
  executing --> verification_required: command returned success
  verification_required --> verified_resolved: reassessment observes expected state
  verification_required --> reopened: state not confirmed
  execution_failed --> pending_approval: revised proposal
  reopened --> pending_approval: new cycle
```

A zero exit code from the execution adapter only means the script ran. The
finding stays open until a separate verification/reassessment step confirms the
expected state; failures and inconclusive checks are recorded as such.

## Routes

- `GET /api/v1/remediation/proposals`, `/proposals/:id`, `/stats`, `/executions`
  (`remediation:read`).
- `POST /api/v1/remediation/proposals/ai` (`remediation:propose`) — request a
  Dolphin draft for a finding.
- `POST /api/v1/remediation/proposals` (`remediation:propose`) — manual
  proposal.
- `POST /api/v1/remediation/proposals/:id/revalidate` (`remediation:propose`).
- `POST /api/v1/remediation/proposals/:id/decision` (`remediation:approve`) —
  approve / reject / request modification / defer / accept risk / cancel.
- `POST /api/v1/remediation/proposals/:id/execute` (`remediation:execute`).
- `POST /api/v1/remediation/proposals/:id/verify` (`remediation:execute`).

## Operator checklist before enabling execution

1. Use only disposable lab targets in `BABUSHKA_REMEDIATION_TARGET_ALLOWLIST`.
2. Set `BABUSHKA_REMEDIATION_ENABLED=true`, `EXECUTOR_ADAPTER=ssh` (or
   `ansible`), `EXECUTOR_SSH_USER`, and a key path or password secret.
3. Populate `EXECUTOR_SSH_HOST_KEY_SHA256` with the real host keys of the
   allowlisted targets and keep host-key verification enabled.
4. Confirm the Integration test for **Execution adapter** reports `configured`.
5. Keep `BABUSHKA_ALLOW_UNVALIDATED_SCRIPTS=false`.
