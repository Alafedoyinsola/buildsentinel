import { z } from 'zod';

export const PermissionTierSchema = z.enum(['read', 'write']);
export type PermissionTier = z.infer<typeof PermissionTierSchema>;

export const SecurityPostureSchema = z.object({
  readOnlyDefault: z.literal(true),
  humanApprovalRequired: z.literal(true),
  writeOperationsEnabled: z.boolean(),
  killSwitchEngaged: z.boolean(),
  traceDirectoryConfigured: z.boolean(),
});
export type SecurityPosture = z.infer<typeof SecurityPostureSchema>;

export const HealthResponseSchema = z.object({
  service: z.literal('BuildSentinel'),
  version: z.string(),
  phase: z.literal('phase-1-foundation'),
  status: z.literal('ok'),
  timestamp: z.string(),
  uptimeSeconds: z.number().nonnegative(),
  securityPosture: SecurityPostureSchema,
});
export type HealthResponse = z.infer<typeof HealthResponseSchema>;

/**
 * Strict type boundary separating directly observed, verifiable facts
 * from inferred agent hypotheses and remediation proposals.
 */
export interface VerifiedEvidence {
  readonly id: string;
  readonly source: 'workflow_run' | 'job' | 'step_log' | 'commit' | 'workflow_file';
  readonly summary: string;
  readonly observedAt: string;
  readonly reference?: string;
}

export interface AgentHypothesis {
  readonly id: string;
  readonly summary: string;
  readonly confidence: 'low' | 'medium' | 'high';
  readonly supportingEvidenceIds: readonly string[];
  readonly proposedRemediation: string;
  readonly requiresHumanApproval: boolean;
}
