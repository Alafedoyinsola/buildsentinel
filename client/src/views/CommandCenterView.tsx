import {
  Activity,
  CheckCircle2,
  ClipboardCheck,
  FileSearch,
  GitBranch,
  Play,
  ShieldAlert,
} from 'lucide-react';
import type { ControlRoomStatus, RemediationProposal } from '../../../shared/approval';
import type { AuditRecord } from '../../../shared/security';
import type { HealthResponse } from '../../../shared/types';
import type { InvestigationSummary } from '../api';

interface CommandCenterViewProps {
  readonly health: HealthResponse | null;
  readonly controlRoom: ControlRoomStatus | null;
  readonly investigations: readonly InvestigationSummary[];
  readonly proposals: readonly RemediationProposal[];
  readonly auditRecords: readonly AuditRecord[];
  readonly onOpenLauncher: () => void;
  readonly onSelectInvestigation: (id: string) => void;
  readonly onNavigate: (view: 'incidents' | 'threats' | 'activity' | 'approvals' | 'control') => void;
}

export function CommandCenterView({
  health,
  controlRoom,
  investigations,
  proposals,
  auditRecords,
  onOpenLauncher,
  onSelectInvestigation,
  onNavigate,
}: CommandCenterViewProps) {
  const completedCount = investigations.filter((i) => i.status === 'completed').length;
  const totalHypotheses = investigations.reduce((sum, i) => sum + i.hypothesisCount, 0);
  const pendingApprovals = proposals.filter((p) => p.status === 'pending').length;
  const failedWorkflows = investigations.filter((i) => i.conclusion === 'failure').length;
  const alertCount = investigations.reduce((sum, i) => sum + i.injectionFindingCount, 0);

  return (
    <div className="bs-stack">
      <section className="glass-panel bs-hero">
        <div className="bs-hero-copy">
          <span className="bs-eyebrow">AUTONOMOUS BUILD INTELLIGENCE · READ-ONLY POSTURE</span>
          <h2 className="bs-hero-title">GitHub Actions Incident Command Center</h2>
          <p className="bs-lead">
            Investigate failed workflows with verified evidence separation, deterministic root-cause
            ranking, prompt-injection defence, and human-gated remediation proposals.
          </p>
        </div>
        <div className="bs-hero-actions">
          <button
            type="button"
            className="bs-btn bs-btn--primary bs-btn--lg"
            onClick={onOpenLauncher}
            disabled={health?.securityPosture.killSwitchEngaged}
          >
            <Play size={16} aria-hidden="true" />
            Start Investigation
          </button>
          <button type="button" className="bs-btn" onClick={() => onNavigate('approvals')}>
            <ClipboardCheck size={15} aria-hidden="true" />
            Review Approvals ({pendingApprovals})
          </button>
        </div>
      </section>

      <section className="bs-kpi-grid" aria-label="Operational metrics">
        <div className="glass-panel bs-kpi">
          <span className="bs-kpi-label">System Health</span>
          <span className="bs-kpi-value bs-text-ok">
            {health?.status === 'ok' ? 'Operational' : 'Offline'}
          </span>
          <span className="bs-kpi-sub">
            {controlRoom?.githubConnection.authenticated
              ? `gh CLI: ${controlRoom.githubConnection.account ?? 'authenticated'}`
              : 'gh CLI not authenticated'}
          </span>
        </div>

        <div className="glass-panel bs-kpi">
          <span className="bs-kpi-label">Investigations Completed</span>
          <span className="bs-kpi-value">{completedCount}</span>
          <span className="bs-kpi-sub">
            {failedWorkflows} failed workflow(s) · {controlRoom?.monitoredRepositories.length ?? 0}{' '}
            repo(s)
          </span>
        </div>

        <div className="glass-panel bs-kpi">
          <span className="bs-kpi-label">Root Causes Identified</span>
          <span className="bs-kpi-value">{totalHypotheses}</span>
          <span className="bs-kpi-sub">Deterministic evidence-linked hypotheses</span>
        </div>

        <div className="glass-panel bs-kpi">
          <span className="bs-kpi-label">Awaiting Human Review</span>
          <span className="bs-kpi-value">{pendingApprovals}</span>
          <span className="bs-kpi-sub">
            {alertCount} prompt-injection alert(s) flagged
          </span>
        </div>
      </section>

      <div className="bs-grid">
        <section className="glass-panel bs-card bs-col-7">
          <div className="bs-card-head">
            <h3 className="bs-card-title">
              <FileSearch size={17} aria-hidden="true" />
              Recent Investigations
            </h3>
            <button type="button" className="bs-btn bs-btn--sm" onClick={() => onNavigate('incidents')}>
              View All
            </button>
          </div>

          {investigations.length === 0 ? (
            <div className="bs-empty">
              No investigations recorded in this session yet. Click{' '}
              <strong>Start Investigation</strong> to analyze a live GitHub Actions run or an
              offline fixture.
            </div>
          ) : (
            <ul className="bs-list">
              {investigations.slice(0, 5).map((item) => (
                <li key={item.investigationId} className="bs-list-row">
                  <div className="bs-list-main">
                    <div className="bs-list-title-row">
                      <span className="bs-list-title">{item.workflowName}</span>
                      {item.isFixture ? (
                        <span className="bs-badge bs-badge--fixture">OFFLINE FIXTURE</span>
                      ) : (
                        <span className="bs-badge bs-badge--live">LIVE GITHUB</span>
                      )}
                      {item.injectionFindingCount > 0 && (
                        <span className="bs-badge bs-badge--danger">
                          <ShieldAlert size={11} aria-hidden="true" />
                          {item.injectionFindingCount} threat(s)
                        </span>
                      )}
                    </div>
                    <div className="bs-list-meta">
                      <GitBranch size={12} aria-hidden="true" />
                      <code>{item.repoFullName}</code> · run #{item.runId} ·{' '}
                      {item.hypothesisCount} hypothesis/hypotheses
                    </div>
                  </div>
                  <button
                    type="button"
                    className="bs-btn bs-btn--sm"
                    onClick={() => onSelectInvestigation(item.investigationId)}
                  >
                    Inspect
                  </button>
                </li>
              ))}
            </ul>
          )}
        </section>

        <section className="glass-panel bs-card bs-col-5">
          <div className="bs-card-head">
            <h3 className="bs-card-title">
              <Activity size={17} aria-hidden="true" />
              Recent Agent Activity
            </h3>
            <button type="button" className="bs-btn bs-btn--sm" onClick={() => onNavigate('activity')}>
              Audit Trace
            </button>
          </div>

          {auditRecords.length === 0 ? (
            <div className="bs-empty">No audit events logged yet.</div>
          ) : (
            <ul className="bs-kv-list">
              {auditRecords.slice(0, 6).map((rec) => (
                <li key={rec.seq} className="bs-kv-item">
                  <div className="bs-activity-line">
                    <span className="bs-mono-dim">#{rec.seq}</span>
                    <span className="bs-activity-action">{rec.action}</span>
                  </div>
                  <span
                    className={`bs-badge ${
                      rec.outcome === 'success'
                        ? 'bs-badge--ok'
                        : rec.outcome === 'flagged' || rec.outcome === 'blocked'
                          ? 'bs-badge--warn'
                          : 'bs-badge--danger'
                    }`}
                  >
                    {rec.outcome}
                  </span>
                </li>
              ))}
            </ul>
          )}

          {controlRoom && (
            <div className="bs-footer-strip">
              <CheckCircle2 size={14} aria-hidden="true" />
              <span>
                Audit Chain:{' '}
                <strong>
                  {controlRoom.auditVerification.valid
                    ? `Verified (${controlRoom.auditVerification.recordCount} records)`
                    : 'Integrity Error'}
                </strong>
              </span>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
