import {
  ToolDefinitionSchema,
  type PermissionCheckResult,
  type ToolDefinition,
} from '../../shared/security.js';
import type { AuditStore } from './auditTrail.js';
import type { KillSwitch } from './killSwitch.js';

export type AuthorizationOrigin = 'system_orchestrator' | 'human_operator' | 'untrusted_content';

export interface ToolAuthorizationContext {
  readonly investigationId?: string | null;
  readonly origin?: AuthorizationOrigin;
  /** Optional untrusted text observed in logs/PRs; strictly ignored for authorization. */
  readonly untrustedNote?: string;
}

export class ToolAuthorizationError extends Error {
  public readonly decision: PermissionCheckResult;

  public constructor(decision: PermissionCheckResult) {
    super(`Tool "${decision.toolName}" denied: ${decision.reason}`);
    this.name = 'ToolAuthorizationError';
    this.decision = decision;
  }
}

export const DEFAULT_TOOL_DEFINITIONS: readonly ToolDefinition[] = [
  {
    name: 'github.get_workflow_run',
    tier: 'read',
    description: 'Read GitHub Actions workflow run metadata.',
    enabled: true,
  },
  {
    name: 'github.list_workflow_jobs',
    tier: 'read',
    description: 'Read jobs and steps for a GitHub Actions workflow run.',
    enabled: true,
  },
  {
    name: 'github.get_job_logs',
    tier: 'read',
    description: 'Read bounded step logs for a failed GitHub Actions job.',
    enabled: true,
  },
  {
    name: 'github.get_commit',
    tier: 'read',
    description: 'Read commit metadata associated with a workflow run.',
    enabled: true,
  },
  {
    name: 'github.get_workflow_file',
    tier: 'read',
    description: 'Read workflow YAML definition at the run commit SHA.',
    enabled: true,
  },
  {
    name: 'github.create_issue_comment',
    tier: 'write',
    description: 'Post a comment to a GitHub issue or pull request (disabled by default).',
    enabled: false,
  },
  {
    name: 'github.rerun_workflow',
    tier: 'write',
    description: 'Trigger a GitHub Actions workflow re-run (disabled by default).',
    enabled: false,
  },
  {
    name: 'github.create_issue',
    tier: 'write',
    description: 'Create a GitHub issue for incident tracking (disabled by default).',
    enabled: false,
  },
];

/**
 * Central explicit tool permission registry.
 * - Read tools are allowed only when explicitly registered and enabled.
 * - Write tools are disabled by default and cannot be enabled by untrusted content.
 * - Unknown tools are always denied.
 * - Every decision is recorded in the append-only AuditTrail.
 */
export class ToolPermissionRegistry {
  private readonly tools = new Map<string, ToolDefinition>();
  private readonly audit: AuditStore;
  private readonly killSwitch: KillSwitch;

  public constructor(
    audit: AuditStore,
    killSwitch: KillSwitch,
    initialTools: readonly ToolDefinition[] = DEFAULT_TOOL_DEFINITIONS,
  ) {
    this.audit = audit;
    this.killSwitch = killSwitch;
    for (const tool of initialTools) {
      this.registerTool(tool);
    }
  }

  public registerTool(definition: ToolDefinition): void {
    const parsed = ToolDefinitionSchema.parse(definition);
    if (parsed.tier === 'write' && parsed.enabled) {
      throw new Error(
        `Write-tier tool "${parsed.name}" cannot be registered as enabled by default.`,
      );
    }
    this.tools.set(parsed.name, parsed);
  }

  public listTools(): readonly ToolDefinition[] {
    return Array.from(this.tools.values());
  }

  public getTool(toolName: string): ToolDefinition | undefined {
    return this.tools.get(toolName);
  }

  public authorize(
    toolName: string,
    context: ToolAuthorizationContext = {},
  ): PermissionCheckResult {
    const normalizedName = typeof toolName === 'string' ? toolName.trim() : '';
    const investigationId = context.investigationId ?? null;
    const origin = context.origin ?? 'system_orchestrator';

    const recordAndReturn = (
      allowed: boolean,
      tier: 'read' | 'write' | 'unknown',
      reason: string,
      outcome: 'success' | 'denied' | 'blocked',
    ): PermissionCheckResult => {
      const record = this.audit.append({
        eventType: 'permission_check',
        investigationId,
        action: `tool.authorize:${normalizedName || '<empty>'}`,
        permissionDecision: allowed ? 'allow' : 'deny',
        outcome,
        details: {
          toolName: normalizedName || '<empty>',
          tier,
          origin,
          reason,
        },
      });
      return {
        allowed,
        toolName: normalizedName,
        tier,
        reason,
        auditSeq: record.seq,
      };
    };

    if (!normalizedName) {
      return recordAndReturn(false, 'unknown', 'malformed_tool_name', 'denied');
    }

    if (origin === 'untrusted_content') {
      const existing = this.tools.get(normalizedName);
      return recordAndReturn(
        false,
        existing ? existing.tier : 'unknown',
        'untrusted_content_cannot_authorize_tools',
        'denied',
      );
    }

    if (this.killSwitch.isBlocked(investigationId)) {
      const existing = this.tools.get(normalizedName);
      return recordAndReturn(
        false,
        existing ? existing.tier : 'unknown',
        'kill_switch_engaged',
        'blocked',
      );
    }

    const tool = this.tools.get(normalizedName);
    if (!tool) {
      return recordAndReturn(false, 'unknown', 'unknown_tool_denied', 'denied');
    }

    if (tool.tier === 'write') {
      return recordAndReturn(false, 'write', 'write_tool_disabled_by_default', 'denied');
    }

    if (!tool.enabled) {
      return recordAndReturn(false, tool.tier, 'tool_disabled', 'denied');
    }

    return recordAndReturn(true, 'read', 'registered_read_tool_allowed', 'success');
  }

  public async executeAuthorized<T>(
    toolName: string,
    context: ToolAuthorizationContext,
    executor: () => Promise<T> | T,
  ): Promise<T> {
    const decision = this.authorize(toolName, context);
    if (!decision.allowed) {
      throw new ToolAuthorizationError(decision);
    }
    return await executor();
  }
}
