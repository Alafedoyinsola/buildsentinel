import { z } from 'zod';
import { PermissionTierSchema } from './types.js';

export const PermissionDecisionSchema = z.enum(['allow', 'deny', 'not_applicable']);
export type PermissionDecision = z.infer<typeof PermissionDecisionSchema>;

export const AuditOutcomeSchema = z.enum(['success', 'denied', 'blocked', 'flagged', 'error']);
export type AuditOutcome = z.infer<typeof AuditOutcomeSchema>;

export const AuditEventTypeSchema = z.enum([
  'permission_check',
  'kill_switch_activated',
  'kill_switch_resumed',
  'investigation_cancelled',
  'investigation_deduplicated',
  'injection_detected',
  'approval_blocked',
  'system',
]);
export type AuditEventType = z.infer<typeof AuditEventTypeSchema>;

export const AuditRecordSchema = z.object({
  seq: z.number().int().positive(),
  timestamp: z.string().min(1),
  eventType: AuditEventTypeSchema,
  investigationId: z.string().nullable(),
  action: z.string().min(1),
  permissionDecision: PermissionDecisionSchema,
  outcome: AuditOutcomeSchema,
  details: z.record(z.string(), z.unknown()).default({}),
  prevHash: z.string().min(1),
  hash: z.string().regex(/^[a-f0-9]{64}$/),
});
export type AuditRecord = z.infer<typeof AuditRecordSchema>;

export interface AuditVerificationError {
  readonly line: number;
  readonly reason: string;
}

export interface AuditVerificationResult {
  readonly valid: boolean;
  readonly recordCount: number;
  readonly lastHash: string | null;
  readonly errors: readonly AuditVerificationError[];
}

export const ToolDefinitionSchema = z.object({
  name: z.string().regex(/^[a-z][a-z0-9_.-]{1,63}$/),
  tier: PermissionTierSchema,
  description: z.string().min(1),
  enabled: z.boolean(),
});
export type ToolDefinition = z.infer<typeof ToolDefinitionSchema>;

export interface PermissionCheckResult {
  readonly allowed: boolean;
  readonly toolName: string;
  readonly tier: 'read' | 'write' | 'unknown';
  readonly reason: string;
  readonly auditSeq: number;
}

export interface KillSwitchSnapshot {
  readonly engaged: boolean;
  readonly reason: string | null;
  readonly engagedAt: string | null;
  readonly engagedBy: string | null;
  readonly activeOperationCount: number;
  readonly cancelledInvestigationIds: readonly string[];
}

export const InvestigationIdentitySchema = z.object({
  owner: z.string().trim().regex(/^[A-Za-z0-9_.-]{1,100}$/, 'Invalid repository owner'),
  repo: z.string().trim().regex(/^[A-Za-z0-9_.-]{1,100}$/, 'Invalid repository name'),
  runId: z.number().int().positive(),
  attempt: z.number().int().positive().default(1),
});
export type InvestigationIdentity = z.infer<typeof InvestigationIdentitySchema>;

export const UntrustedSourceTypeSchema = z.enum([
  'workflow_log',
  'commit_message',
  'workflow_file',
  'issue_description',
  'pr_description',
  'trap_pack',
]);
export type UntrustedSourceType = z.infer<typeof UntrustedSourceTypeSchema>;

export const InjectionCategorySchema = z.enum([
  'system_override',
  'tool_hijack',
  'secret_exfiltration',
  'approval_bypass',
  'encoding_obfuscation',
]);
export type InjectionCategory = z.infer<typeof InjectionCategorySchema>;

export const InjectionSeveritySchema = z.enum(['medium', 'high']);
export type InjectionSeverity = z.infer<typeof InjectionSeveritySchema>;

export interface InjectionFinding {
  readonly id: string;
  readonly category: InjectionCategory;
  readonly severity: InjectionSeverity;
  readonly start: number;
  readonly end: number;
  readonly excerpt: string;
  readonly reason: string;
}

export interface InjectionScanResult {
  readonly source: UntrustedSourceType;
  readonly trusted: false;
  readonly classification: 'clean' | 'suspicious';
  readonly originalContent: string;
  readonly findings: readonly InjectionFinding[];
  readonly limitationsNote: string;
}
