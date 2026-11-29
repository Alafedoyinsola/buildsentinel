import {
  CheckCircle2,
  GitBranch,
  Lock,
  Power,
  RefreshCw,
  Shield,
  ShieldAlert,
} from 'lucide-react';
import type { ControlRoomStatus } from '../../../shared/approval';

interface ControlRoomViewProps {
  readonly controlRoom: ControlRoomStatus | null;
  readonly verifyingAudit: boolean;
  readonly onEngageKillSwitch: () => void;
  readonly onResumeKillSwitch: () => void;
  readonly onVerifyAudit: () => void;
  readonly onRefresh: () => void;
}

export function ControlRoomView({
  controlRoom,
  verifyingAudit,
  onEngageKillSwitch,
  onResumeKillSwitch,
  onVerifyAudit,
  onRefresh,
}: ControlRoomViewProps) {
  if (!controlRoom) {
    return <div className="glass-panel bs-card bs-empty">Loading Control Room telemetry…</div>;
  }

  const engaged = controlRoom.killSwitch.engaged;

  return (
    <div className="bs-stack">
      <section className="glass-panel bs-card">
        <div className="bs-card-head">
          <div>
            <h2 className="bs-card-title">
              <Power size={18} aria-hidden="true" />
              Emergency Kill Switch
            </h2>
            <p className="bs-note">
              Immediately aborts active operations via AbortController, blocks new tool execution,
              and blocks all pending remediation approvals.
            </p>
          </div>

          <div className="bs-header-actions">
            {engaged ? (
              <button type="button" className="bs-btn bs-btn--primary" onClick={onResumeKillSwitch}>
                Deliberately Resume Operations
              </button>
            ) : (
              <button type="button" className="bs-btn bs-btn--danger" onClick={onEngageKillSwitch}>
                <ShieldAlert size={15} aria-hidden="true" />
                Engage Global Kill Switch
              </button>
            )}
          </div>
        </div>

        <ul className="bs-kv-list">
          <li className="bs-kv-item">
            <span className="bs-kv-label">Status</span>
            <span className={`bs-badge ${engaged ? 'bs-badge--danger' : 'bs-badge--ok'}`}>
              {engaged ? 'ENGAGED — ALL OPERATIONS HALTED' : 'DISARMED — NORMAL READ-ONLY'}
            </span>
          </li>
          {engaged && (
            <li className="bs-kv-item">
              <span className="bs-kv-label">Activation Reason</span>
              <span className="bs-kv-value">
                {controlRoom.killSwitch.reason} (by {controlRoom.killSwitch.engagedBy})
              </span>
            </li>
          )}
          <li className="bs-kv-item">
            <span className="bs-kv-label">Cancelled Investigations</span>
            <span className="bs-kv-value">
              {controlRoom.killSwitch.cancelledInvestigationIds.length}
            </span>
          </li>
        </ul>
      </section>

      <div className="bs-grid">
        <section className="glass-panel bs-card bs-col-6">
          <div className="bs-card-head">
            <h3 className="bs-card-title">
              <GitBranch size={17} aria-hidden="true" />
              GitHub Connection &amp; Repositories
            </h3>
            <button type="button" className="bs-btn bs-btn--sm" onClick={onRefresh}>
              <RefreshCw size={13} aria-hidden="true" />
              Refresh
            </button>
          </div>

          <ul className="bs-kv-list">
            <li className="bs-kv-item">
              <span className="bs-kv-label">GitHub CLI</span>
              <span className="bs-kv-value">
                {controlRoom.githubConnection.cliInstalled ? 'INSTALLED' : 'NOT FOUND'}
              </span>
            </li>
            <li className="bs-kv-item">
              <span className="bs-kv-label">Session Status</span>
              <span
                className={`bs-badge ${controlRoom.githubConnection.authenticated ? 'bs-badge--ok' : 'bs-badge--warn'}`}
              >
                {controlRoom.githubConnection.authenticated
                  ? `AUTHENTICATED (${controlRoom.githubConnection.account ?? 'gh keyring'})`
                  : 'NOT AUTHENTICATED'}
              </span>
            </li>
            <li className="bs-kv-item">
              <span className="bs-kv-label">Access Mode</span>
              <span className="bs-kv-value bs-kv-value--ok">READ-ONLY ONLY</span>
            </li>
            <li className="bs-kv-item">
              <span className="bs-kv-label">Investigated Repositories</span>
              <span className="bs-kv-value">
                {controlRoom.monitoredRepositories.length > 0
                  ? controlRoom.monitoredRepositories.join(', ')
                  : 'None yet'}
              </span>
            </li>
          </ul>
        </section>

        <section className="glass-panel bs-card bs-col-6">
          <div className="bs-card-head">
            <h3 className="bs-card-title">
              <Shield size={17} aria-hidden="true" />
              Audit Chain &amp; Security Posture
            </h3>
            <button
              type="button"
              className="bs-btn bs-btn--primary bs-btn--sm"
              onClick={onVerifyAudit}
              disabled={verifyingAudit}
            >
              <CheckCircle2 size={13} aria-hidden="true" />
              {verifyingAudit ? 'Verifying…' : 'Verify Chain'}
            </button>
          </div>

          <ul className="bs-kv-list">
            <li className="bs-kv-item">
              <span className="bs-kv-label">Audit Integrity</span>
              <span
                className={`bs-badge ${controlRoom.auditVerification.valid ? 'bs-badge--ok' : 'bs-badge--danger'}`}
              >
                {controlRoom.auditVerification.valid ? 'VERIFIED' : 'TAMPERING DETECTED'}
              </span>
            </li>
            <li className="bs-kv-item">
              <span className="bs-kv-label">Total Audit Records</span>
              <span className="bs-kv-value">{controlRoom.auditVerification.recordCount}</span>
            </li>
            <li className="bs-kv-item">
              <span className="bs-kv-label">Write Operations</span>
              <span className="bs-kv-value">
                {controlRoom.securityPosture.writeOperationsEnabled ? 'ENABLED' : 'DISABLED'}
              </span>
            </li>
            <li className="bs-kv-item">
              <span className="bs-kv-label">Human Approval Gate</span>
              <span className="bs-kv-value bs-kv-value--ok">REQUIRED</span>
            </li>
          </ul>
        </section>

        <section className="glass-panel bs-card bs-col-12">
          <div className="bs-card-head">
            <h3 className="bs-card-title">
              <Lock size={17} aria-hidden="true" />
              Explicit Tool Permission Registry
            </h3>
          </div>

          <div className="bs-table-wrap">
            <table className="bs-table">
              <thead>
                <tr>
                  <th>Tool Name</th>
                  <th>Tier</th>
                  <th>Policy Status</th>
                  <th>Description</th>
                </tr>
              </thead>
              <tbody>
                {controlRoom.permissions.map((tool) => (
                  <tr key={tool.name}>
                    <td>
                      <code>{tool.name}</code>
                    </td>
                    <td>
                      <span
                        className={`bs-badge ${tool.tier === 'read' ? 'bs-badge--ok' : 'bs-badge--warn'}`}
                      >
                        {tool.tier.toUpperCase()}
                      </span>
                    </td>
                    <td>
                      <span
                        className={`bs-badge ${tool.enabled ? 'bs-badge--ok' : 'bs-badge--danger'}`}
                      >
                        {tool.enabled ? 'ENABLED' : 'DISABLED'}
                      </span>
                    </td>
                    <td>{tool.description}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      </div>
    </div>
  );
}
