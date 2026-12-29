import net from 'node:net';
import { RemediationExecution, RemediationProposal } from '../models/remediation';
import { Finding } from '../models/findings';
import { Asset } from '../models/assets';
import { config } from '../config';
import { errors } from '../core/errors';
import { logger } from '../core/logger';
import { randomId } from '../core/ids';
import { sha256Hex } from '../core/crypto';
import { ipMatchesAllowlist } from '../utils/network';
import { resolveIntegration } from '../integrations/service';
import { createExecutor } from '../integrations/executor';
import { generateRemediationDraft, type AiActor } from './aiService';
import { validateScript, type ScriptValidationResult } from './validationService';
import { verifyFindingByReassessment } from './assessmentService';
import { recordAudit } from './auditService';

export interface RemediationActor {
  userId: string;
  email: string;
  role: string;
}

function requireRemediationEnabled(): void {
  if (!config.remediation.enabled) {
    throw errors.conflict(
      'Remediation execution is disabled. Set BABUSHKA_REMEDIATION_ENABLED=true and review docs/REMEDIATION_SECURITY.md before enabling it.',
    );
  }
}

export function targetIsAllowlisted(targetHost: string): boolean {
  const allowlist = config.remediation.targetAllowlist;
  if (allowlist.length === 0) return false;
  if (allowlist.includes(targetHost)) return true;
  return net.isIP(targetHost) ? ipMatchesAllowlist(targetHost, allowlist) : false;
}

function validationSummary(validation: ScriptValidationResult) {
  return {
    status: validation.status,
    passed: validation.passed,
    checkedAt: new Date(),
    checks: validation.checks,
    blockingIssues: validation.blockingIssues,
    validatorVersion: validation.validatorVersion,
  };
}

async function resolveTarget(finding: { assetId: string; assetHostname?: string | null }): Promise<{ targetHost: string; hostname: string; assetId: string }> {
  const asset = await Asset.findOne({ assetId: finding.assetId }).lean();
  if (asset?.ip) return { targetHost: asset.ip, hostname: asset.hostname, assetId: asset.assetId };
  if (asset?.hostname) return { targetHost: asset.hostname, hostname: asset.hostname, assetId: asset.assetId };
  throw errors.conflict(
    `Cannot determine a remediation target for asset ${finding.assetId}. Sync asset inventory so an IP or hostname is known.`,
  );
}

export async function createAiProposal(
  findingId: string,
  actor: { userId?: string; email?: string; role?: string },
  options: { notes?: string; analysisId?: string } = {},
): Promise<Record<string, unknown>> {
  const finding = await Finding.findById(findingId).lean();
  if (!finding) throw errors.notFound('Finding not found');
  if (!finding.assetId) throw errors.conflict('Finding has no asset');
  if (['resolved', 'false_positive'].includes(finding.status)) {
    throw errors.conflict(`Finding is ${finding.status}; remediation is not applicable`);
  }

  const target = await resolveTarget(finding);
  const draft = await generateRemediationDraft(findingId, actor as AiActor, {
    analysisId: options.analysisId,
    operatorNotes: options.notes,
  });
  const validation = await validateScript({
    language: draft.draft.script.language,
    content: draft.draft.script.content,
    targetOs: draft.draft.script.targetOs,
    requiresReboot: draft.draft.requiresReboot,
  });

  const proposalId = randomId('rem');
  await RemediationProposal.create({
    proposalId,
    findingId: finding._id,
    analysisId: draft.analysisId,
    assetId: finding.assetId,
    assetHostname: target.hostname,
    targetHost: target.targetHost,
    title: draft.draft.title,
    summary: draft.draft.summary,
    riskLevel: draft.draft.riskLevel,
    script: {
      language: draft.draft.script.language,
      content: draft.draft.script.content,
      hash: validation.scriptHash,
      purpose: draft.draft.script.purpose,
      targetOs: draft.draft.script.targetOs,
      requiredPrivileges: draft.draft.script.requiredPrivileges,
      preconditions: draft.draft.script.preconditions,
      expectedChanges: draft.draft.script.expectedChanges,
      risks: draft.draft.script.risks,
      validationSteps: draft.draft.script.validationSteps,
      rollbackSteps: draft.draft.script.rollbackSteps,
      explanation: draft.draft.script.explanation,
    },
    validation: validationSummary(validation),
    status: validation.passed ? 'pending_approval' : 'validation_failed',
    createdBy: actor.userId as never,
    isTest: false,
  });

  await recordAudit({
    action: 'remediation.proposal_created',
    actor: actor.userId
      ? { type: 'user', userId: actor.userId, email: actor.email, role: actor.role as never }
      : { type: 'system', label: 'ai' },
    resource: { type: 'remediation_proposal', name: proposalId },
    outcome: 'success',
    details: {
      proposalId,
      findingId,
      validationStatus: validation.status,
      riskLevel: draft.draft.riskLevel,
      scriptHash: validation.scriptHash,
    },
  });

  return { proposalId, validation: validationSummary(validation), draft: draft.draft };
}

export async function createManualProposal(
  findingId: string,
  actor: { userId?: string; email?: string; role?: string },
  input: {
    title: string;
    summary: string;
    language: 'bash' | 'ansible' | 'config';
    content: string;
    riskLevel?: 'low' | 'medium' | 'high' | 'critical';
    targetOs?: string;
    rollbackSteps?: string[];
    purpose?: string;
  },
): Promise<Record<string, unknown>> {
  const finding = await Finding.findById(findingId).lean();
  if (!finding) throw errors.notFound('Finding not found');
  const target = await resolveTarget(finding);
  const validation = await validateScript({
    language: input.language,
    content: input.content,
    targetOs: input.targetOs,
  });
  const proposalId = randomId('rem');
  await RemediationProposal.create({
    proposalId,
    findingId: finding._id,
    assetId: finding.assetId,
    assetHostname: target.hostname,
    targetHost: target.targetHost,
    title: input.title.slice(0, 200),
    summary: input.summary.slice(0, 2000),
    riskLevel: input.riskLevel ?? 'medium',
    script: {
      language: input.language,
      content: input.content,
      hash: validation.scriptHash,
      purpose: input.purpose,
      targetOs: input.targetOs,
      requiredPrivileges: 'root (sudo -n)',
      rollbackSteps: input.rollbackSteps ?? [],
      explanation: 'Manually authored script submitted for independent validation.',
    },
    validation: validationSummary(validation),
    status: validation.passed ? 'pending_approval' : 'validation_failed',
    createdBy: actor.userId as never,
  });
  await recordAudit({
    action: 'remediation.proposal_created',
    actor: { type: 'user', userId: actor.userId, email: actor.email, role: actor.role as never },
    resource: { type: 'remediation_proposal', name: proposalId },
    outcome: 'success',
    details: { proposalId, findingId, manual: true, validationStatus: validation.status, scriptHash: validation.scriptHash },
  });
  return { proposalId, validation: validationSummary(validation) };
}

export async function revalidateProposal(proposalId: string, actor: RemediationActor): Promise<Record<string, unknown>> {
  const proposal = await RemediationProposal.findOne({ proposalId });
  if (!proposal) throw errors.notFound('Proposal not found');
  if (!['draft', 'validation_failed', 'pending_approval', 'modification_requested'].includes(proposal.status)) {
    throw errors.conflict(`Cannot revalidate a proposal in status ${proposal.status}`);
  }
  const validation = await validateScript({
    language: proposal.script?.language ?? 'bash',
    content: proposal.script?.content ?? '',
    targetOs: proposal.script?.targetOs ?? undefined,
  });
  proposal.validation = validationSummary(validation) as never;
  if (proposal.script) proposal.script.hash = validation.scriptHash;
  proposal.status = validation.passed ? 'pending_approval' : 'validation_failed';
  await proposal.save();
  await recordAudit({
    action: 'remediation.proposal_validated',
    actor: { type: 'user', userId: actor.userId, email: actor.email, role: actor.role as never },
    resource: { type: 'remediation_proposal', name: proposalId },
    outcome: validation.passed ? 'success' : 'failure',
    details: validationSummary(validation),
  });
  return validationSummary(validation);
}

export async function decideProposal(
  proposalId: string,
  decision: 'approve' | 'reject' | 'request_modification' | 'defer' | 'accept_risk',
  actor: RemediationActor,
  comment?: string,
): Promise<Record<string, unknown>> {
  // The decisions subdocument array is typed by Mongoose's inferred schema
  // type; plain objects are valid at runtime.
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const proposal: any = await RemediationProposal.findOne({ proposalId });
  if (!proposal) throw errors.notFound('Proposal not found');
  if (proposal.status === 'executing' || proposal.status === 'verified_resolved') {
    throw errors.conflict(`Proposal is ${proposal.status} and cannot be decided`);
  }
  if (decision === 'approve') {
    if (!['pending_approval', 'modification_requested', 'validation_failed'].includes(proposal.status)) {
      throw errors.conflict(`Proposal is ${proposal.status} and cannot be approved`);
    }
    const content = proposal.script?.content ?? '';
    const currentHash = sha256Hex(content);
    if (!proposal.validation?.passed || proposal.validation?.status !== 'passed') {
      throw errors.conflict(
        `Proposal validation is ${proposal.validation?.status ?? 'missing'}. Re-run validation before approval.`,
      );
    }
    if (proposal.script?.hash && proposal.script.hash !== currentHash) {
      // The script changed after validation: fail closed and re-validate.
      const validation = await validateScript({
        language: proposal.script.language ?? 'bash',
        content,
        targetOs: proposal.script.targetOs ?? undefined,
      });
      proposal.validation = validationSummary(validation) as never;
      proposal.script.hash = validation.scriptHash;
      await proposal.save();
      if (!validation.passed) {
        throw errors.conflict('Script changed since validation and failed re-validation');
      }
    }
    if (!targetIsAllowlisted(proposal.targetHost)) {
      throw errors.conflict(
        `Target ${proposal.targetHost} is not in BABUSHKA_REMEDIATION_TARGET_ALLOWLIST. Approval blocked by policy.`,
      );
    }
    proposal.status = 'approved';
    proposal.approvedScriptHash = currentHash;
    proposal.approvedBy = actor.userId as never;
    proposal.approvedAt = new Date();
    proposal.decisions = [
      ...(proposal.decisions ?? []),
      {
        decision,
        by: actor.userId as never,
        byEmail: actor.email,
        at: new Date(),
        comment,
        scriptHash: currentHash,
      },
    ];
    await Finding.updateOne({ _id: proposal.findingId }, { $set: { status: 'remediation_pending' } });
  } else if (decision === 'reject') {
    proposal.status = 'rejected';
    proposal.decisions = [
      ...(proposal.decisions ?? []),
      { decision, by: actor.userId as never, byEmail: actor.email, at: new Date(), comment },
    ];
  } else if (decision === 'request_modification') {
    proposal.status = 'modification_requested';
    proposal.decisions = [
      ...(proposal.decisions ?? []),
      { decision, by: actor.userId as never, byEmail: actor.email, at: new Date(), comment },
    ];
  } else if (decision === 'defer') {
    proposal.status = 'deferred';
    proposal.decisions = [
      ...(proposal.decisions ?? []),
      { decision, by: actor.userId as never, byEmail: actor.email, at: new Date(), comment },
    ];
  } else {
    proposal.status = 'accepted_risk';
    proposal.decisions = [
      ...(proposal.decisions ?? []),
      { decision, by: actor.userId as never, byEmail: actor.email, at: new Date(), comment },
    ];
    await Finding.updateOne(
      { _id: proposal.findingId },
      {
        $set: {
          status: 'accepted_risk',
          statusReason: comment ?? 'Risk accepted during remediation review',
          riskAcceptedBy: actor.userId as never,
          riskAcceptedUntil: new Date(Date.now() + 90 * 24 * 60 * 60 * 1000),
        },
      },
    );
  }
  await proposal.save();
  await recordAudit({
    action: `remediation.${decision}`,
    actor: { type: 'user', userId: actor.userId, email: actor.email, role: actor.role as never },
    resource: { type: 'remediation_proposal', name: proposalId },
    outcome: 'success',
    details: { proposalId, decision, comment, scriptHash: proposal.approvedScriptHash },
  });
  return { proposalId, status: proposal.status };
}

export async function executeProposal(proposalId: string, actor: RemediationActor): Promise<Record<string, unknown>> {
  requireRemediationEnabled();
  const proposal = await RemediationProposal.findOne({ proposalId });
  if (!proposal) throw errors.notFound('Proposal not found');
  if (proposal.status !== 'approved') throw errors.conflict(`Proposal must be approved (current: ${proposal.status})`);
  const content = proposal.script?.content ?? '';
  const contentHash = sha256Hex(content);
  if (!proposal.approvedScriptHash || proposal.approvedScriptHash !== contentHash) {
    throw errors.conflict('Script hash no longer matches the approved hash. Re-approval is required.');
  }
  if (!proposal.validation?.passed) throw errors.conflict('Proposal has not passed independent validation');
  if (!targetIsAllowlisted(proposal.targetHost ?? '')) {
    throw errors.conflict(`Target ${proposal.targetHost} is not in the remediation allowlist`);
  }
  if (!(await Finding.exists({ _id: proposal.findingId }))) throw errors.conflict('Linked finding no longer exists');

  const resolved = await resolveIntegration('executor');
  if (!resolved.configured) {
    throw errors.conflict(`Execution adapter is not configured: ${resolved.missing.join(', ')}`);
  }
  const executor = createExecutor(resolved);
  if (executor.name === 'disabled') throw errors.conflict('Execution adapter is disabled');

  const executionId = randomId('rex');
  const execution = await RemediationExecution.create({
    executionId,
    proposalId: proposal._id,
    assetId: proposal.assetId,
    targetHost: proposal.targetHost,
    adapter: executor.name,
    status: 'running',
    scriptHash: contentHash,
    requestedBy: actor.userId as never,
    approvedBy: proposal.approvedBy as never,
    startedAt: new Date(),
  });

  proposal.status = 'executing';
  proposal.executionIds = [...(proposal.executionIds ?? []), execution._id];
  await proposal.save();

  await recordAudit({
    action: 'remediation.execution_started',
    actor: { type: 'user', userId: actor.userId, email: actor.email, role: actor.role as never },
    resource: { type: 'remediation_execution', id: executionId },
    outcome: 'success',
    details: { proposalId, target: proposal.targetHost, adapter: executor.name, scriptHash: contentHash },
  });

  const started = Date.now();
  try {
    const result = await executor.execute({
      host: proposal.targetHost ?? '',
      script: content,
      language: (proposal.script?.language ?? 'bash') as 'bash' | 'powershell' | 'ansible' | 'config',
      timeoutSeconds: config.remediation.executionTimeoutSeconds,
    });
    execution.status =
      result.status === 'succeeded' ? 'succeeded' : result.status === 'timed_out' ? 'timed_out' : result.status === 'blocked' ? 'blocked' : 'failed';
    execution.exitCode = result.exitCode;
    execution.stdout = result.stdout?.slice(0, 20000);
    execution.stderr = result.stderr?.slice(0, 20000);
    execution.error = result.error;
    execution.finishedAt = new Date();
    execution.durationMs = result.durationMs ?? Date.now() - started;
    execution.verification = { status: 'pending', checkedAt: undefined };
    await execution.save();

    // Exit code is transport evidence only. Resolution is decided by reassessment.
    proposal.status = 'verification_required';
    proposal.verification = { status: 'pending', method: 'reassessment', checkedAt: new Date() };
    await proposal.save();

    await recordAudit({
      action: 'remediation.execution_finished',
      actor: { type: 'system', label: 'execution-adapter' },
      resource: { type: 'remediation_execution', id: executionId },
      outcome: execution.status === 'succeeded' ? 'success' : 'failure',
      details: {
        proposalId,
        adapter: executor.name,
        exitCode: result.exitCode,
        status: execution.status,
        durationMs: execution.durationMs,
        resolutionClaimed: false,
        note: 'A zero exit code is not treated as proof of remediation; verification is required.',
      },
    });

    return {
      executionId,
      status: execution.status,
      exitCode: result.exitCode ?? null,
      durationMs: execution.durationMs,
      verification: 'pending',
      message: 'Execution finished. The finding is NOT marked resolved until an independent reassessment confirms it.',
    };
  } catch (err) {
    const error = err as Error;
    execution.status = 'failed';
    execution.error = error.message.slice(0, 2000);
    execution.finishedAt = new Date();
    execution.durationMs = Date.now() - started;
    await execution.save();
    proposal.status = 'execution_failed';
    await proposal.save();
    await recordAudit({
      action: 'remediation.execution_failed',
      actor: { type: 'system', label: 'execution-adapter' },
      resource: { type: 'remediation_execution', id: executionId },
      outcome: 'failure',
      details: { proposalId, error: error.message },
    });
    throw errors.unavailable('execution adapter', error.message);
  }
}

export async function verifyProposal(proposalId: string, actor: RemediationActor): Promise<Record<string, unknown>> {
  const proposal = await RemediationProposal.findOne({ proposalId });
  if (!proposal) throw errors.notFound('Proposal not found');
  if (!['verification_required', 'execution_failed', 'verified_resolved', 'reopened'].includes(proposal.status)) {
    throw errors.conflict(`Verification requires an executed proposal (current: ${proposal.status})`);
  }
  const findingId = String(proposal.findingId);
  const lastExecution = await RemediationExecution.findOne({ proposalId: proposal._id }).sort({ createdAt: -1 });
  let outcome: { resolved: boolean; status: string; message: string };
  try {
    outcome = await verifyFindingByReassessment(findingId);
  } catch (err) {
    outcome = { resolved: false, status: 'inconclusive', message: (err as Error).message };
  }
  const verificationStatus = outcome.status === 'inconclusive' ? 'inconclusive' : outcome.resolved ? 'verified' : 'failed';
  proposal.verification = {
    status: verificationStatus,
    method: 'reassessment',
    checkedAt: new Date(),
    details: {
      findingStatus: outcome.status,
      resolved: outcome.resolved,
      message: outcome.message,
      executionId: lastExecution?.executionId,
    },
  };
  if (outcome.resolved) {
    proposal.status = 'verified_resolved';
  } else if (outcome.status === 'inconclusive') {
    proposal.status = 'verification_required';
  } else {
    proposal.status = 'reopened';
  }
  await proposal.save();
  if (lastExecution) {
    lastExecution.verification = {
      status: verificationStatus,
      checkedAt: new Date(),
      findingResolved: outcome.resolved,
      details: { message: outcome.message, findingStatus: outcome.status },
    };
    await lastExecution.save();
  }
  await recordAudit({
    action: 'remediation.verified',
    actor: { type: 'user', userId: actor.userId, email: actor.email, role: actor.role as never },
    resource: { type: 'remediation_proposal', name: proposalId },
    outcome: verificationStatus === 'verified' ? 'success' : verificationStatus === 'failed' ? 'failure' : 'denied',
    details: {
      proposalId,
      findingId,
      verificationStatus,
      message: outcome.message,
      caveat: 'Verification is based on a fresh scanner/Wazuh query, not on the execution exit code.',
    },
  });
  return { proposalId, status: proposal.status, verification: proposal.verification };
}

export async function listProposals(filter: {
  status?: string;
  assetId?: string;
  findingId?: string;
  limit?: number;
}): Promise<Record<string, unknown>[]> {
  const query: Record<string, unknown> = {};
  if (filter.status) query.status = filter.status;
  if (filter.assetId) query.assetId = filter.assetId;
  if (filter.findingId) query.findingId = filter.findingId;
  const docs = await RemediationProposal.find(query).sort({ createdAt: -1 }).limit(Math.min(200, filter.limit ?? 50)).lean();
  return docs.map((doc) => ({ ...doc, _id: String(doc._id) }));
}

export async function getProposal(proposalId: string): Promise<Record<string, unknown>> {
  const proposal = await RemediationProposal.findOne({ proposalId }).lean();
  if (!proposal) throw errors.notFound('Proposal not found');
  const executions = await RemediationExecution.find({ proposalId: proposal._id }).sort({ createdAt: -1 }).limit(20).lean();
  const finding = await Finding.findById(proposal.findingId).lean();
  return { ...proposal, _id: String(proposal._id), executions, finding };
}

export async function listExecutions(limit = 50): Promise<Record<string, unknown>[]> {
  const docs = await RemediationExecution.find({}).sort({ createdAt: -1 }).limit(Math.min(200, limit)).lean();
  return docs.map((doc) => ({ ...doc, _id: String(doc._id) }));
}

export async function proposalStats(): Promise<Record<string, unknown>> {
  const [byStatus, executions, verified, failedVerification] = await Promise.all([
    RemediationProposal.aggregate([{ $group: { _id: '$status', count: { $sum: 1 } } }, { $sort: { count: -1 } }]),
    RemediationExecution.countDocuments({}),
    RemediationProposal.countDocuments({ status: 'verified_resolved' }),
    RemediationProposal.countDocuments({ 'verification.status': 'failed' }),
  ]);
  const awaitingApproval = await RemediationProposal.countDocuments({ status: 'pending_approval' });
  return {
    byStatus: byStatus.map((entry) => ({ status: entry._id, count: entry.count })),
    awaitingApproval,
    executions,
    verifiedResolved: verified,
    failedVerification,
    executionEnabled: config.remediation.enabled,
    allowlist: config.remediation.targetAllowlist,
  };
}

export async function expireStaleExecutions(): Promise<number> {
  const cutoff = new Date(Date.now() - 30 * 60 * 1000);
  const result = await RemediationExecution.updateMany(
    { status: 'running', startedAt: { $lt: cutoff } },
    { $set: { status: 'timed_out', error: 'Execution abandoned; no completion was recorded', finishedAt: new Date() } },
  ).catch((err) => {
    logger.warn({ err }, 'failed to expire stale remediation executions');
    return { modifiedCount: 0 };
  });
  return result.modifiedCount ?? 0;
}
