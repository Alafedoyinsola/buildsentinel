import { z } from 'zod';
import type {
  AuditVerificationError,
  AuditVerificationResult,
  KillSwitchSnapshot,
  ToolDefinition,
} from './security.js';
import type { SecurityPosture } from './types.js';

export const ApprovalStatusSchema = z.enum([
  'pending',
  'approved_dry_run_only',
  'rejected',
  'blocked_by_kill_switch',
]);
export type ApprovalStatus = z.infer<typeof ApprovalStatusSchema>;

export const ProposalActionTypeSchema = z.enum([
  'github.create_issue_comment',
  'github.rerun_workflow',
  'github.create_issue',
  'local_remediation',
]);
export type ProposalActionType = z.infer<typeof ProposalActionTypeSchema>;

export const RemediationProposalSchema = z.object({
  id: z.string().min(1),
  investigationId: z.string().min(1),
  hypothesisId: z.string().min(1),
  actionType: ProposalActionTypeSchema,
  title: z.string().min(1),
  explanation: z.string().min(1),
  dryRunPreview: z.string().min(1),
  supportingEvidenceIds: z.array(z.string().min(1)),
  status: ApprovalStatusSchema,
  writeExecuted: z.literal(false),
  permissionCheckSummary: z.string().nullable(),
  createdAt: z.string().min(1),
  decidedAt: z.string().nullable(),
  decidedBy: z.string().nullable(),
  decisionNote: z.string().nullable(),
});
export type RemediationProposal = z.infer<typeof RemediationProposalSchema>;

export const InvestigationProgressStageSchema = z.enum([
  'validating_target',
  'collecting_evidence',
  'inspecting_jobs',
  'checking_suspicious_content',
  'analyzing_root_causes',
  'preparing_remediation',
  'completed',
  'failed',
  'cancelled',
]);
export type InvestigationProgressStage = z.infer<typeof InvestigationProgressStageSchema>;

export const InvestigationProgressEventSchema = z.object({
  investigationId: z.string().min(1),
  stage: InvestigationProgressStageSchema,
  message: z.string().min(1),
  timestamp: z.string().min(1),
  done: z.boolean(),
  error: z.string().optional(),
});
export type InvestigationProgressEvent = z.infer<typeof InvestigationProgressEventSchema>;

export interface ControlRoomStatus {
  readonly githubConnection: {
    readonly cliInstalled: boolean;
    readonly authenticated: boolean;
    readonly account: string | null;
    readonly mode: 'read-only';
  };
  readonly securityPosture: SecurityPosture;
  readonly killSwitch: KillSwitchSnapshot;
  readonly permissions: readonly ToolDefinition[];
  readonly auditVerification: AuditVerificationResult;
  readonly monitoredRepositories: readonly string[];
}

export type { AuditVerificationError };
