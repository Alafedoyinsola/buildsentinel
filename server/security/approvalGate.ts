import crypto from 'node:crypto';
import {
  RemediationProposalSchema,
  type ProposalActionType,
  type RemediationProposal,
} from '../../shared/approval.js';
import type { InvestigationReport } from '../../shared/investigation.js';
import type { AuditTrail } from './auditTrail.js';
import { KillSwitchActiveError, type KillSwitch } from './killSwitch.js';
import type { ToolPermissionRegistry } from './toolRegistry.js';

export class ApprovalNotFoundError extends Error {
  public constructor(id: string) {
    super(`Remediation proposal "${id}" not found.`);
    this.name = 'ApprovalNotFoundError';
  }
}

export class ApprovalStateError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = 'ApprovalStateError';
  }
}

function inferActionType(stepTitle: string, stepAction: string): ProposalActionType {
  const combined = `${stepTitle} ${stepAction}`.toLowerCase();
  if (combined.includes('re-run') || combined.includes('rerun')) {
    return 'github.rerun_workflow';
  }
  if (combined.includes('comment')) {
    return 'github.create_issue_comment';
  }
  if (combined.includes('issue')) {
    return 'github.create_issue';
  }
  return 'github.create_issue_comment';
}

function buildDryRunPreview(
  report: InvestigationReport,
  actionType: ProposalActionType,
  stepTitle: string,
  stepAction: string,
  hypothesisTitle: string,
  evidenceIds: readonly string[],
): string {
  const target = `${report.identity.owner}/${report.identity.repo} (run #${report.identity.runId}, attempt ${report.identity.attempt})`;
  const originTag = report.isFixture ? '[OFFLINE FIXTURE — NO LIVE GITHUB TARGET]' : '[READ-ONLY DRY RUN — WRITES DISABLED]';

  return [
    originTag,
    `Proposed Tool: ${actionType}`,
    `Target: ${target}`,
    `Action: ${stepTitle}`,
    `Details: ${stepAction}`,
    `Root-Cause Hypothesis: ${hypothesisTitle}`,
    `Supporting Evidence IDs: ${evidenceIds.join(', ') || 'none'}`,
    `Execution Policy: Write operations are disabled by default. Approving records human authorization only and will NOT mutate GitHub.`,
  ].join('\n');
}

/**
 * Human Approval Gate for state-changing remediation proposals.
 * - Never executes GitHub write operations (writeExecuted is always false).
 * - Checks KillSwitch and ToolPermissionRegistry before recording approval.
 * - Records every staging, approval, rejection, and block event in AuditTrail.
 */
export class ApprovalGate {
  private readonly proposals = new Map<string, RemediationProposal>();
  private readonly dedupeKeys = new Set<string>();
  private readonly audit: AuditTrail;
  private readonly killSwitch: KillSwitch;
  private readonly toolRegistry: ToolPermissionRegistry;

  public constructor(
    audit: AuditTrail,
    killSwitch: KillSwitch,
    toolRegistry: ToolPermissionRegistry,
  ) {
    this.audit = audit;
    this.killSwitch = killSwitch;
    this.toolRegistry = toolRegistry;
  }

  public stageProposalsForReport(report: InvestigationReport): readonly RemediationProposal[] {
    const created: RemediationProposal[] = [];

    for (const hyp of report.hypotheses) {
      for (const step of hyp.remediationSteps) {
        if (step.riskLevel !== 'requires_human_approval') {
          continue;
        }
        const dedupeKey = `${report.investigationId}::${hyp.id}::${step.title}`;
        if (this.dedupeKeys.has(dedupeKey)) {
          continue;
        }

        const actionType = inferActionType(step.title, step.action);
        const id = `prop-${crypto.createHash('sha256').update(dedupeKey).digest('hex').slice(0, 12)}`;
        const proposal: RemediationProposal = RemediationProposalSchema.parse({
          id,
          investigationId: report.investigationId,
          hypothesisId: hyp.id,
          actionType,
          title: step.title,
          explanation: `${step.action} (Linked to hypothesis "${hyp.title}" with ${hyp.confidence} confidence.)`,
          dryRunPreview: buildDryRunPreview(
            report,
            actionType,
            step.title,
            step.action,
            hyp.title,
            hyp.supportingEvidenceIds,
          ),
          supportingEvidenceIds: [...hyp.supportingEvidenceIds],
          status: 'pending',
          writeExecuted: false,
          permissionCheckSummary: null,
          createdAt: new Date().toISOString(),
          decidedAt: null,
          decidedBy: null,
          decisionNote: null,
        });

        this.proposals.set(id, proposal);
        this.dedupeKeys.add(dedupeKey);
        created.push(proposal);

        this.audit.append({
          eventType: 'system',
          investigationId: report.investigationId,
          action: `approval.staged:${actionType}`,
          permissionDecision: 'not_applicable',
          outcome: 'success',
          details: {
            proposalId: id,
            hypothesisId: hyp.id,
            actionType,
            evidenceCount: hyp.supportingEvidenceIds.length,
          },
        });
      }
    }

    return created;
  }

  public list(statusFilter?: RemediationProposal['status']): readonly RemediationProposal[] {
    const all = Array.from(this.proposals.values()).sort((a, b) =>
      b.createdAt.localeCompare(a.createdAt),
    );
    if (!statusFilter) {
      return all;
    }
    return all.filter((p) => p.status === statusFilter);
  }

  public get(id: string): RemediationProposal | undefined {
    return this.proposals.get(id);
  }

  public approve(id: string, actor: string, note?: string): RemediationProposal {
    const cleanActor = actor.trim();
    if (!cleanActor) {
      throw new ApprovalStateError('Operator identity (actor) is required to approve a proposal.');
    }

    const existing = this.proposals.get(id);
    if (!existing) {
      throw new ApprovalNotFoundError(id);
    }
    if (existing.status !== 'pending') {
      throw new ApprovalStateError(
        `Proposal "${id}" is already finalized with status "${existing.status}".`,
      );
    }

    // 1. Enforce kill switch & per-investigation cancellation first.
    try {
      this.killSwitch.assertApprovalAllowed(existing.investigationId);
    } catch (err) {
      if (err instanceof KillSwitchActiveError) {
        const blocked: RemediationProposal = {
          ...existing,
          status: 'blocked_by_kill_switch',
          decidedAt: new Date().toISOString(),
          decidedBy: cleanActor,
          decisionNote: err.message,
          permissionCheckSummary: 'Blocked by active kill switch or cancelled investigation.',
        };
        this.proposals.set(id, blocked);
      }
      throw err;
    }

    // 2. Run explicit permission check against ToolPermissionRegistry.
    //    Write tools remain disabled by default; approval NEVER enables GitHub writes.
    const permCheck = this.toolRegistry.authorize(existing.actionType, {
      investigationId: existing.investigationId,
      origin: 'human_operator',
    });

    const permissionSummary = permCheck.allowed
      ? 'Read-only tool authorized; no write executed.'
      : `Human approval recorded (dry-run only). Execution blocked by policy: ${permCheck.reason} (write operations disabled by default).`;

    const updated: RemediationProposal = RemediationProposalSchema.parse({
      ...existing,
      status: 'approved_dry_run_only',
      writeExecuted: false,
      permissionCheckSummary: permissionSummary,
      decidedAt: new Date().toISOString(),
      decidedBy: cleanActor,
      decisionNote: note?.trim() || null,
    });

    this.proposals.set(id, updated);

    this.audit.append({
      eventType: 'system',
      investigationId: existing.investigationId,
      action: `approval.approved_dry_run:${existing.actionType}`,
      permissionDecision: permCheck.allowed ? 'allow' : 'deny',
      outcome: 'success',
      details: {
        proposalId: id,
        actor: cleanActor,
        writeExecuted: false,
        policyReason: permCheck.reason,
        note: updated.decisionNote,
      },
    });

    return updated;
  }

  public reject(id: string, actor: string, reason: string): RemediationProposal {
    const cleanActor = actor.trim();
    const cleanReason = reason.trim();
    if (!cleanActor || !cleanReason) {
      throw new ApprovalStateError('Both actor and reason are required to reject a proposal.');
    }

    const existing = this.proposals.get(id);
    if (!existing) {
      throw new ApprovalNotFoundError(id);
    }
    if (existing.status !== 'pending') {
      throw new ApprovalStateError(
        `Proposal "${id}" is already finalized with status "${existing.status}".`,
      );
    }

    const updated: RemediationProposal = RemediationProposalSchema.parse({
      ...existing,
      status: 'rejected',
      writeExecuted: false,
      permissionCheckSummary: 'Rejected by human operator; no action executed.',
      decidedAt: new Date().toISOString(),
      decidedBy: cleanActor,
      decisionNote: cleanReason,
    });

    this.proposals.set(id, updated);

    this.audit.append({
      eventType: 'system',
      investigationId: existing.investigationId,
      action: `approval.rejected:${existing.actionType}`,
      permissionDecision: 'deny',
      outcome: 'denied',
      details: {
        proposalId: id,
        actor: cleanActor,
        reason: cleanReason,
      },
    });

    return updated;
  }
}
