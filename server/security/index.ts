import path from 'node:path';
import { ApprovalGate } from './approvalGate.js';
import { AuditTrail } from './auditTrail.js';
import { InvestigationDeduplicator } from './deduplicator.js';
import { KillSwitch } from './killSwitch.js';
import { PromptInjectionDetector } from './promptInjection.js';
import { ToolPermissionRegistry } from './toolRegistry.js';

export interface SecurityCore {
  readonly audit: AuditTrail;
  readonly killSwitch: KillSwitch;
  readonly toolRegistry: ToolPermissionRegistry;
  readonly deduplicator: InvestigationDeduplicator;
  readonly injectionDetector: PromptInjectionDetector;
  readonly approvalGate: ApprovalGate;
}

export function createSecurityCore(tracesDir: string, auditFileName = 'audit.jsonl'): SecurityCore {
  const auditFilePath = path.join(tracesDir, auditFileName);
  const audit = new AuditTrail(auditFilePath);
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

export { ApprovalGate, ApprovalNotFoundError, ApprovalStateError } from './approvalGate.js';
export { AuditTrail, computeRecordHash, GENESIS_HASH } from './auditTrail.js';
export { InvestigationDeduplicator, buildInvestigationKey } from './deduplicator.js';
export { KillSwitch, KillSwitchActiveError, RESUME_CONFIRMATION_PHRASE } from './killSwitch.js';
export { INJECTION_LIMITATIONS_NOTE, PromptInjectionDetector } from './promptInjection.js';
export {
  DEFAULT_TOOL_DEFINITIONS,
  ToolAuthorizationError,
  ToolPermissionRegistry,
} from './toolRegistry.js';
