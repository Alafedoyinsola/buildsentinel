import { useMemo, useState } from 'react';
import { Check, ClipboardCheck, Lock, X } from 'lucide-react';
import type { RemediationProposal } from '../../../shared/approval';

interface ApprovalCenterViewProps {
  readonly proposals: readonly RemediationProposal[];
  readonly killSwitchEngaged: boolean;
  readonly onApprove: (proposal: RemediationProposal) => void;
  readonly onReject: (proposal: RemediationProposal) => void;
}

export function ApprovalCenterView({
  proposals,
  killSwitchEngaged,
  onApprove,
  onReject,
}: ApprovalCenterViewProps) {
  const [statusFilter, setStatusFilter] = useState<'all' | 'pending' | 'decided'>('all');

  const filtered = useMemo(() => {
    if (statusFilter === 'pending') {
      return proposals.filter((p) => p.status === 'pending');
    }
    if (statusFilter === 'decided') {
      return proposals.filter((p) => p.status !== 'pending');
    }
    return proposals;
  }, [proposals, statusFilter]);

  return (
    <div className="bs-stack">
      <section className="glass-panel bs-card">
        <div className="bs-card-head">
          <h2 className="bs-card-title">
            <ClipboardCheck size={18} aria-hidden="true" />
            Human Approval Center
          </h2>
          <span className="bs-badge bs-badge--warn">
            <Lock size={12} aria-hidden="true" />
            WRITES DISABLED (DRY-RUN ONLY)
          </span>
        </div>
        <p className="bs-lead">
          State-changing GitHub actions are disabled by default and never executed autonomously.
          Approving a proposal records explicit human authorization and permission audit evidence
          without mutating GitHub.
        </p>

        <div className="bs-chip-row" role="group" aria-label="Filter proposals">
          {(['all', 'pending', 'decided'] as const).map((mode) => (
            <button
              key={mode}
              type="button"
              className={`bs-chip ${statusFilter === mode ? 'bs-chip--active' : ''}`}
              onClick={() => setStatusFilter(mode)}
            >
              {mode === 'all'
                ? `All (${proposals.length})`
                : mode === 'pending'
                  ? `Pending (${proposals.filter((p) => p.status === 'pending').length})`
                  : `Decided (${proposals.filter((p) => p.status !== 'pending').length})`}
            </button>
          ))}
        </div>
      </section>

      {filtered.length === 0 ? (
        <section className="glass-panel bs-card bs-empty">
          No remediation proposals in this view. Run a failed workflow investigation (e.g.{' '}
          <code>failed-ts-build</code>) to stage an evidence-backed remediation proposal.
        </section>
      ) : (
        <section className="bs-stack">
          {filtered.map((prop) => {
            const isPending = prop.status === 'pending';
            return (
              <article key={prop.id} className="glass-panel bs-card">
                <div className="bs-card-head">
                  <div>
                    <div className="bs-list-title-row">
                      <h3 className="bs-card-title">{prop.title}</h3>
                      <span
                        className={`bs-badge ${
                          prop.status === 'pending'
                            ? 'bs-badge--warn'
                            : prop.status === 'approved_dry_run_only'
                              ? 'bs-badge--ok'
                              : 'bs-badge--danger'
                        }`}
                      >
                        {prop.status === 'approved_dry_run_only'
                          ? 'APPROVED (DRY-RUN ONLY — NOT EXECUTED)'
                          : prop.status.toUpperCase().replace(/_/g, ' ')}
                      </span>
                    </div>
                    <p className="bs-note">
                      Tool: <code>{prop.actionType}</code> · Investigation:{' '}
                      <code>{prop.investigationId}</code> · Evidence:{' '}
                      {prop.supportingEvidenceIds.join(', ')}
                    </p>
                  </div>

                  {isPending && (
                    <div className="bs-header-actions">
                      <button
                        type="button"
                        className="bs-btn bs-btn--primary bs-btn--sm"
                        onClick={() => onApprove(prop)}
                        disabled={killSwitchEngaged}
                      >
                        <Check size={14} aria-hidden="true" />
                        Approve (Dry-Run)
                      </button>
                      <button
                        type="button"
                        className="bs-btn bs-btn--danger bs-btn--sm"
                        onClick={() => onReject(prop)}
                      >
                        <X size={14} aria-hidden="true" />
                        Reject
                      </button>
                    </div>
                  )}
                </div>

                <p className="bs-evidence-text">{prop.explanation}</p>
                <pre className="bs-code-excerpt">{prop.dryRunPreview}</pre>

                {prop.permissionCheckSummary && (
                  <div className="bs-evidence-ref">
                    <strong>Policy Result:</strong> {prop.permissionCheckSummary}
                    {prop.decidedBy && ` · Decided by ${prop.decidedBy}`}
                    {prop.decisionNote && ` · Note: "${prop.decisionNote}"`}
                  </div>
                )}
              </article>
            );
          })}
        </section>
      )}
    </div>
  );
}
