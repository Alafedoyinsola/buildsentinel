import {
  InvestigationIdentitySchema,
  type InvestigationIdentity,
} from '../../shared/security.js';
import type { AuditStore } from './auditTrail.js';

export type InvestigationLockStatus = 'in_progress' | 'completed';

export interface DeduplicationResult<T> {
  readonly investigationId: string;
  readonly deduplicated: boolean;
  readonly status: InvestigationLockStatus;
  readonly promise: Promise<T>;
}

interface ActiveEntry<T> {
  readonly investigationId: string;
  readonly promise: Promise<T>;
}

interface CompletedEntry<T> {
  readonly investigationId: string;
  readonly value: T;
  readonly completedAt: string;
}

export function buildInvestigationKey(rawIdentity: InvestigationIdentity): string {
  const id = InvestigationIdentitySchema.parse(rawIdentity);
  return `${id.owner.toLowerCase()}/${id.repo.toLowerCase()}#${id.runId}@${id.attempt}`;
}

/**
 * Prevents simultaneous duplicate investigations for the same
 * (owner, repo, runId, attempt) tuple and returns existing status/results
 * when duplicate requests arrive.
 */
export class InvestigationDeduplicator<T = unknown> {
  private readonly active = new Map<string, ActiveEntry<T>>();
  private readonly completed = new Map<string, CompletedEntry<T>>();
  private readonly audit: AuditStore;

  public constructor(audit: AuditStore) {
    this.audit = audit;
  }

  public isLocked(rawIdentity: InvestigationIdentity): boolean {
    const key = buildInvestigationKey(rawIdentity);
    return this.active.has(key);
  }

  public getStatus(rawIdentity: InvestigationIdentity): 'idle' | 'in_progress' | 'completed' {
    const key = buildInvestigationKey(rawIdentity);
    if (this.active.has(key)) {
      return 'in_progress';
    }
    if (this.completed.has(key)) {
      return 'completed';
    }
    return 'idle';
  }

  public getCompletedResult(rawIdentity: InvestigationIdentity): T | undefined {
    const key = buildInvestigationKey(rawIdentity);
    return this.completed.get(key)?.value;
  }

  /**
   * Synchronously checks and acquires the lock before invoking `runner`,
   * guaranteeing concurrent callers in the same tick share one execution.
   * Locks are always released on completion, failure, or cancellation.
   */
  public runOrReuse(
    rawIdentity: InvestigationIdentity,
    runner: (investigationId: string) => Promise<T>,
  ): DeduplicationResult<T> {
    const key = buildInvestigationKey(rawIdentity);

    const existingActive = this.active.get(key);
    if (existingActive) {
      this.audit.append({
        eventType: 'investigation_deduplicated',
        investigationId: existingActive.investigationId,
        action: 'investigation.deduplicate',
        permissionDecision: 'not_applicable',
        outcome: 'blocked',
        details: {
          key,
          reason: 'already_in_progress',
        },
      });
      return {
        investigationId: existingActive.investigationId,
        deduplicated: true,
        status: 'in_progress',
        promise: existingActive.promise,
      };
    }

    const existingCompleted = this.completed.get(key);
    if (existingCompleted) {
      this.audit.append({
        eventType: 'investigation_deduplicated',
        investigationId: existingCompleted.investigationId,
        action: 'investigation.deduplicate',
        permissionDecision: 'not_applicable',
        outcome: 'success',
        details: {
          key,
          reason: 'returning_completed_result',
        },
      });
      return {
        investigationId: existingCompleted.investigationId,
        deduplicated: true,
        status: 'completed',
        promise: Promise.resolve(existingCompleted.value),
      };
    }

    const investigationId = key;
    const executionPromise = (async () => {
      try {
        const result = await runner(investigationId);
        this.completed.set(key, {
          investigationId,
          value: result,
          completedAt: new Date().toISOString(),
        });
        return result;
      } finally {
        // Always release the active lock on completion, error, or cancellation.
        this.active.delete(key);
      }
    })();

    this.active.set(key, {
      investigationId,
      promise: executionPromise,
    });

    return {
      investigationId,
      deduplicated: false,
      status: 'in_progress',
      promise: executionPromise,
    };
  }
}
