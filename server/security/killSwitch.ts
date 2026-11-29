import type { KillSwitchSnapshot } from '../../shared/security.js';
import type { AuditStore } from './auditTrail.js';

export const RESUME_CONFIRMATION_PHRASE = 'CONFIRM_RESUME_BUILDSENTINEL';

export class KillSwitchActiveError extends Error {
  public readonly investigationId: string | null;

  public constructor(message: string, investigationId: string | null = null) {
    super(message);
    this.name = 'KillSwitchActiveError';
    this.investigationId = investigationId;
  }
}

export class KillSwitch {
  private engaged = false;
  private reason: string | null = null;
  private engagedAt: string | null = null;
  private engagedBy: string | null = null;

  private readonly activeControllers = new Map<string, AbortController>();
  private readonly cancelledInvestigations = new Set<string>();
  private readonly audit: AuditStore;

  public constructor(audit: AuditStore) {
    this.audit = audit;
  }

  public isGlobalEngaged(): boolean {
    return this.engaged;
  }

  public isInvestigationCancelled(investigationId: string): boolean {
    return this.cancelledInvestigations.has(investigationId);
  }

  public isBlocked(investigationId?: string | null): boolean {
    if (this.engaged) {
      return true;
    }
    if (investigationId && this.cancelledInvestigations.has(investigationId)) {
      return true;
    }
    return false;
  }

  public getSnapshot(): KillSwitchSnapshot {
    return {
      engaged: this.engaged,
      reason: this.reason,
      engagedAt: this.engagedAt,
      engagedBy: this.engagedBy,
      activeOperationCount: this.activeControllers.size,
      cancelledInvestigationIds: Array.from(this.cancelledInvestigations),
    };
  }

  /**
   * Registers an active operation and returns an AbortSignal bound to both
   * the global kill switch and per-investigation cancellation.
   */
  public registerOperation(investigationId: string): AbortSignal {
    if (!investigationId || !investigationId.trim()) {
      throw new Error('investigationId is required to register an operation.');
    }

    const controller = new AbortController();
    if (this.engaged) {
      controller.abort(new KillSwitchActiveError('Global kill switch is engaged.', investigationId));
      return controller.signal;
    }
    if (this.cancelledInvestigations.has(investigationId)) {
      controller.abort(
        new KillSwitchActiveError(`Investigation ${investigationId} was cancelled.`, investigationId),
      );
      return controller.signal;
    }

    this.activeControllers.set(investigationId, controller);
    return controller.signal;
  }

  public releaseOperation(investigationId: string): void {
    this.activeControllers.delete(investigationId);
  }

  public engageGlobal(reason: string, actor: string): KillSwitchSnapshot {
    const cleanReason = reason.trim();
    const cleanActor = actor.trim();
    if (!cleanReason || !cleanActor) {
      throw new Error('Both reason and actor are required to engage the global kill switch.');
    }

    this.engaged = true;
    this.reason = cleanReason;
    this.engagedAt = new Date().toISOString();
    this.engagedBy = cleanActor;

    const abortedIds: string[] = [];
    for (const [id, controller] of this.activeControllers.entries()) {
      if (!controller.signal.aborted) {
        controller.abort(new KillSwitchActiveError(`Global kill switch engaged: ${cleanReason}`, id));
        abortedIds.push(id);
      }
    }
    this.activeControllers.clear();

    this.audit.append({
      eventType: 'kill_switch_activated',
      investigationId: null,
      action: 'kill_switch.engage_global',
      permissionDecision: 'not_applicable',
      outcome: 'blocked',
      details: {
        actor: cleanActor,
        reason: cleanReason,
        abortedOperationCount: abortedIds.length,
        abortedInvestigationIds: abortedIds,
      },
    });

    return this.getSnapshot();
  }

  public cancelInvestigation(investigationId: string, reason: string, actor: string): boolean {
    const cleanId = investigationId.trim();
    const cleanReason = reason.trim();
    const cleanActor = actor.trim();
    if (!cleanId || !cleanReason || !cleanActor) {
      throw new Error('investigationId, reason, and actor are required to cancel an investigation.');
    }

    this.cancelledInvestigations.add(cleanId);
    const controller = this.activeControllers.get(cleanId);
    let abortedActive = false;

    if (controller && !controller.signal.aborted) {
      controller.abort(new KillSwitchActiveError(`Investigation cancelled: ${cleanReason}`, cleanId));
      abortedActive = true;
    }
    this.activeControllers.delete(cleanId);

    this.audit.append({
      eventType: 'investigation_cancelled',
      investigationId: cleanId,
      action: 'kill_switch.cancel_investigation',
      permissionDecision: 'not_applicable',
      outcome: 'blocked',
      details: {
        actor: cleanActor,
        reason: cleanReason,
        abortedActiveOperation: abortedActive,
      },
    });

    return abortedActive;
  }

  /**
   * Blocks any pending human approval execution while the kill switch is active
   * or the target investigation has been cancelled.
   */
  public assertApprovalAllowed(investigationId?: string | null): void {
    if (!this.isBlocked(investigationId)) {
      return;
    }

    const reason = this.engaged
      ? 'Pending approval blocked because global kill switch is engaged.'
      : `Pending approval blocked because investigation ${investigationId ?? 'unknown'} was cancelled.`;

    this.audit.append({
      eventType: 'approval_blocked',
      investigationId: investigationId ?? null,
      action: 'approval.gate_check',
      permissionDecision: 'deny',
      outcome: 'blocked',
      details: { reason },
    });

    throw new KillSwitchActiveError(reason, investigationId ?? null);
  }

  /**
   * Requires an explicit deliberate confirmation phrase and operator identity
   * before resuming from a global kill switch halt.
   */
  public resumeGlobal(confirmationPhrase: string, actor: string): KillSwitchSnapshot {
    const cleanActor = actor.trim();
    if (!cleanActor) {
      throw new Error('Operator actor identity is required to resume from kill switch.');
    }
    if (confirmationPhrase !== RESUME_CONFIRMATION_PHRASE) {
      this.audit.append({
        eventType: 'kill_switch_resumed',
        investigationId: null,
        action: 'kill_switch.resume_global',
        permissionDecision: 'deny',
        outcome: 'denied',
        details: {
          actor: cleanActor,
          reason: 'Invalid confirmation phrase.',
        },
      });
      throw new Error('Explicit confirmation phrase mismatch; kill switch remains engaged.');
    }

    const previousReason = this.reason;
    this.engaged = false;
    this.reason = null;
    this.engagedAt = null;
    this.engagedBy = null;

    this.audit.append({
      eventType: 'kill_switch_resumed',
      investigationId: null,
      action: 'kill_switch.resume_global',
      permissionDecision: 'allow',
      outcome: 'success',
      details: {
        actor: cleanActor,
        previousReason,
      },
    });

    return this.getSnapshot();
  }
}
