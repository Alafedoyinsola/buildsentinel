import path from 'node:path';
import type { AppConfig } from '../config.js';
import { ApprovalGate } from './approvalGate.js';
import { AuditTrail, type AuditStore } from './auditTrail.js';
import { InvestigationDeduplicator } from './deduplicator.js';
import { KillSwitch } from './killSwitch.js';
import { PromptInjectionDetector } from './promptInjection.js';
import { SupabaseAuditTrail } from './supabaseAuditTrail.js';
import { ToolPermissionRegistry } from './toolRegistry.js';

export interface SecurityCore {
  readonly audit: AuditStore;
  readonly killSwitch: KillSwitch;
  readonly toolRegistry: ToolPermissionRegistry;
  readonly deduplicator: InvestigationDeduplicator;
  readonly injectionDetector: PromptInjectionDetector;
  readonly approvalGate: ApprovalGate;
}

export function createSecurityCoreWithAudit(audit: AuditStore): SecurityCore {
  const killSwitch = new KillSwitch(audit);
  const toolRegistry = new ToolPermissionRegistry(audit, killSwitch);
  const deduplicator = new InvestigationDeduplicator(audit);
  const injectionDetector = new PromptInjectionDetector(audit);
  const approvalGate = new ApprovalGate(audit, killSwitch, toolRegistry);

  return {
    audit,
    killSwitch,
    toolRegistry,
    deduplicator,
    injectionDetector,
    approvalGate,
  };
}

export function createSecurityCore(tracesDir: string, auditFileName = 'audit.jsonl'): SecurityCore & {
  readonly audit: AuditTrail;
} {
  const auditFilePath = path.join(tracesDir, auditFileName);
  const audit = new AuditTrail(auditFilePath);
  const core = createSecurityCoreWithAudit(audit);
  return {
    ...core,
    audit,
  };
}

export function createSecurityCoreFromConfig(config: AppConfig): SecurityCore {
  if (config.auditStore === 'supabase') {
    if (!config.supabaseUrl || !config.supabaseServiceRoleKey) {
      throw new Error(
        'Cannot initialize Supabase audit store without SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY.',
      );
    }
    const audit = new SupabaseAuditTrail({
      supabaseUrl: config.supabaseUrl,
      serviceRoleKey: config.supabaseServiceRoleKey,
    });
    return createSecurityCoreWithAudit(audit);
  }

  return createSecurityCore(config.tracesDir);
}

export { ApprovalGate, ApprovalNotFoundError, ApprovalStateError } from './approvalGate.js';
export {
  AuditPersistenceError,
  AuditTrail,
  GENESIS_HASH,
  computeRecordHash,
  verifyAuditRecords,
  type AuditStore,
} from './auditTrail.js';
export { InvestigationDeduplicator, buildInvestigationKey } from './deduplicator.js';
export { KillSwitch, KillSwitchActiveError, RESUME_CONFIRMATION_PHRASE } from './killSwitch.js';
export { INJECTION_LIMITATIONS_NOTE, PromptInjectionDetector } from './promptInjection.js';
export { SupabaseAuditTrail } from './supabaseAuditTrail.js';
export {
  DEFAULT_TOOL_DEFINITIONS,
  ToolAuthorizationError,
  ToolPermissionRegistry,
} from './toolRegistry.js';
