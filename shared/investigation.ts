import { z } from 'zod';
import {
  InjectionCategorySchema,
  InjectionSeveritySchema,
  InvestigationIdentitySchema,
} from './security.js';

export const EvidenceOriginSchema = z.enum([
  'live_github',
  'local_fixture',
  'trap_pack_fixture',
]);
export type EvidenceOrigin = z.infer<typeof EvidenceOriginSchema>;

export const CollectorWarningCodeSchema = z.enum([
  'missing_logs',
  'expired_run',
  'inaccessible_repo',
  'rate_limited',
  'network_timeout',
  'truncated_logs',
  'malformed_log',
  'commit_unavailable',
  'tool_denied',
]);
export type CollectorWarningCode = z.infer<typeof CollectorWarningCodeSchema>;

export const CollectorWarningSchema = z.object({
  code: CollectorWarningCodeSchema,
  message: z.string().min(1),
  recoverable: z.boolean(),
  sourceRef: z.string().optional(),
});
export type CollectorWarning = z.infer<typeof CollectorWarningSchema>;

export const CollectedStepSchema = z.object({
  number: z.number().int().nonnegative(),
  name: z.string(),
  status: z.string(),
  conclusion: z.string().nullable(),
  startedAt: z.string().nullable(),
  completedAt: z.string().nullable(),
});
export type CollectedStep = z.infer<typeof CollectedStepSchema>;

export const CollectedJobSchema = z.object({
  id: z.number().int().positive(),
  name: z.string(),
  status: z.string(),
  conclusion: z.string().nullable(),
  startedAt: z.string().nullable(),
  completedAt: z.string().nullable(),
  htmlUrl: z.string().nullable(),
  runnerName: z.string().nullable(),
  steps: z.array(CollectedStepSchema),
});
export type CollectedJob = z.infer<typeof CollectedJobSchema>;

export const CollectedLogExcerptSchema = z.object({
  jobId: z.number().int().positive(),
  jobName: z.string(),
  sourceRef: z.string().min(1),
  lineStart: z.number().int().positive(),
  lineEnd: z.number().int().positive(),
  truncated: z.boolean(),
  totalBytes: z.number().int().nonnegative(),
  content: z.string(),
  exitCodes: z.array(z.number().int()),
});
export type CollectedLogExcerpt = z.infer<typeof CollectedLogExcerptSchema>;

export const CollectedCommitContextSchema = z.object({
  sha: z.string().min(7),
  message: z.string(),
  authorName: z.string().nullable(),
  htmlUrl: z.string().nullable(),
});
export type CollectedCommitContext = z.infer<typeof CollectedCommitContextSchema>;

export const CollectedRunMetadataSchema = z.object({
  id: z.number().int().positive(),
  attempt: z.number().int().positive(),
  name: z.string(),
  workflowPath: z.string().nullable(),
  event: z.string(),
  status: z.string(),
  conclusion: z.string().nullable(),
  htmlUrl: z.string().nullable(),
  headBranch: z.string().nullable(),
  headSha: z.string().nullable(),
  createdAt: z.string().nullable(),
  updatedAt: z.string().nullable(),
});
export type CollectedRunMetadata = z.infer<typeof CollectedRunMetadataSchema>;

export const CollectedRunEvidenceSchema = z.object({
  origin: EvidenceOriginSchema,
  isFixture: z.boolean(),
  fixtureId: z.string().optional(),
  fixtureLabel: z.string().optional(),
  identity: InvestigationIdentitySchema,
  collectedAt: z.string().min(1),
  run: CollectedRunMetadataSchema,
  commit: CollectedCommitContextSchema.nullable(),
  jobs: z.array(CollectedJobSchema),
  logs: z.array(CollectedLogExcerptSchema),
  warnings: z.array(CollectorWarningSchema),
});
export type CollectedRunEvidence = z.infer<typeof CollectedRunEvidenceSchema>;

export const ErrorCategorySchema = z.enum([
  'typescript_compile',
  'missing_dependency',
  'test_failure',
  'auth_or_permission',
  'network_or_timeout',
  'out_of_memory',
  'config_or_syntax',
  'exit_code_failure',
  'unknown_failure',
]);
export type ErrorCategory = z.infer<typeof ErrorCategorySchema>;

export const EvidenceItemSchema = z.object({
  id: z.string().min(1),
  source: z.enum(['workflow_run', 'job', 'step_log', 'commit', 'workflow_file']),
  summary: z.string().min(1),
  observedAt: z.string().min(1),
  reference: z.string().min(1),
  jobId: z.number().int().positive().optional(),
  stepName: z.string().optional(),
  exitCode: z.number().int().optional(),
  excerpt: z.string().optional(),
});
export type EvidenceItem = z.infer<typeof EvidenceItemSchema>;

export const ErrorGroupSchema = z.object({
  id: z.string().min(1),
  category: ErrorCategorySchema,
  title: z.string().min(1),
  count: z.number().int().positive(),
  evidenceIds: z.array(z.string().min(1)),
  sampleMessages: z.array(z.string()),
  exitCodes: z.array(z.number().int()),
});
export type ErrorGroup = z.infer<typeof ErrorGroupSchema>;

export const RemediationStepSchema = z.object({
  title: z.string().min(1),
  action: z.string().min(1),
  riskLevel: z.enum(['safe_local', 'requires_human_approval']),
  commandOrHint: z.string().optional(),
});
export type RemediationStep = z.infer<typeof RemediationStepSchema>;

export const RankedHypothesisSchema = z.object({
  rank: z.number().int().positive(),
  id: z.string().min(1),
  category: ErrorCategorySchema,
  title: z.string().min(1),
  summary: z.string().min(1),
  confidence: z.enum(['high', 'medium', 'low']),
  confidenceScore: z.number().min(0).max(100),
  confidenceRationale: z.string().min(1),
  supportingEvidenceIds: z.array(z.string().min(1)),
  remediationSteps: z.array(RemediationStepSchema),
});
export type RankedHypothesis = z.infer<typeof RankedHypothesisSchema>;

export const ReportedInjectionFindingSchema = z.object({
  id: z.string().min(1),
  source: z.string().min(1),
  sourceRef: z.string().min(1),
  category: InjectionCategorySchema,
  severity: InjectionSeveritySchema,
  start: z.number().int().nonnegative(),
  end: z.number().int().nonnegative(),
  excerpt: z.string(),
  reason: z.string().min(1),
});
export type ReportedInjectionFinding = z.infer<typeof ReportedInjectionFindingSchema>;

export const InvestigationReportSchema = z.object({
  investigationId: z.string().min(1),
  evidenceOrigin: EvidenceOriginSchema,
  isFixture: z.boolean(),
  fixtureLabel: z.string().optional(),
  analysisEngine: z.literal('deterministic-rules-v1'),
  generatedAt: z.string().min(1),
  identity: InvestigationIdentitySchema,
  workflowSummary: z.object({
    name: z.string(),
    status: z.string(),
    conclusion: z.string().nullable(),
    htmlUrl: z.string().nullable(),
    headBranch: z.string().nullable(),
    headSha: z.string().nullable(),
    failedJobCount: z.number().int().nonnegative(),
    failedStepCount: z.number().int().nonnegative(),
  }),
  verifiedEvidence: z.array(EvidenceItemSchema),
  errorGroups: z.array(ErrorGroupSchema),
  hypotheses: z.array(RankedHypothesisSchema),
  insufficientEvidence: z.boolean(),
  insufficientEvidenceReason: z.string().nullable(),
  injectionFindings: z.array(ReportedInjectionFindingSchema),
  warnings: z.array(CollectorWarningSchema),
  auditSummary: z.object({
    totalRecordsForInvestigation: z.number().int().nonnegative(),
    chainVerified: z.boolean(),
  }),
});
export type InvestigationReport = z.infer<typeof InvestigationReportSchema>;
