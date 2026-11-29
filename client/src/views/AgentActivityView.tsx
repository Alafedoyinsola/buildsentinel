import { useMemo, useState } from 'react';
import { Activity, CheckCircle2, RefreshCw, ShieldAlert } from 'lucide-react';
import type { InvestigationProgressEvent } from '../../../shared/approval';
import type { AuditRecord, AuditVerificationResult } from '../../../shared/security';

interface AgentActivityViewProps {
  readonly progressEvents: readonly InvestigationProgressEvent[];
  readonly auditRecords: readonly AuditRecord[];
  readonly verification: AuditVerificationResult | null;
  readonly onRefresh: () => void;
}

export function AgentActivityView({
  progressEvents,
  auditRecords,
  verification,
  onRefresh,
}: AgentActivityViewProps) {
  const [eventFilter, setEventFilter] = useState<string>('all');

  const eventTypes = useMemo(
    () => Array.from(new Set(auditRecords.map((r) => r.eventType))),
    [auditRecords],
  );

  const filteredRecords = useMemo(
    () =>
      eventFilter === 'all'
        ? auditRecords
        : auditRecords.filter((r) => r.eventType === eventFilter),
    [auditRecords, eventFilter],
  );

  return (
    <div className="bs-stack">
      <div className="bs-grid">
        <section className="glass-panel bs-card bs-col-5">
          <div className="bs-card-head">
            <h2 className="bs-card-title">
              <Activity size={17} aria-hidden="true" />
              Live Investigation Progress
            </h2>
            <span className="bs-badge bs-badge--ok">SSE CONNECTED</span>
          </div>

          {progressEvents.length === 0 ? (
            <div className="bs-empty">
              No live progress events recorded yet. Start an investigation to observe real backend
              stage transitions.
            </div>
          ) : (
            <ul className="bs-evidence-list">
              {progressEvents.slice(0, 15).map((evt, idx) => (
                <li key={`${evt.investigationId}-${evt.stage}-${idx}`} className="bs-evidence-item">
                  <div className="bs-evidence-head">
                    <span className="bs-badge">{evt.stage}</span>
                    <code className="bs-mono-dim">{evt.investigationId}</code>
                  </div>
                  <p className="bs-evidence-text">{evt.message}</p>
                  <div className="bs-evidence-ref">
                    {new Date(evt.timestamp).toLocaleTimeString()}
                  </div>
                </li>
              ))}
            </ul>
          )}
        </section>

        <section className="glass-panel bs-card bs-col-7">
          <div className="bs-card-head">
            <div>
              <h2 className="bs-card-title">Append-Only Audit Trace</h2>
              {verification && (
                <p className="bs-note">
                  {verification.valid ? (
                    <>
                      <CheckCircle2 size={13} aria-hidden="true" /> SHA-256 hash chain verified (
                      {verification.recordCount} records)
                    </>
                  ) : (
                    <>
                      <ShieldAlert size={13} aria-hidden="true" /> Chain verification failed (
                      {verification.errors.length} error(s))
                    </>
                  )}
                </p>
              )}
            </div>
            <button type="button" className="bs-btn bs-btn--sm" onClick={onRefresh}>
              <RefreshCw size={13} aria-hidden="true" />
              Refresh
            </button>
          </div>

          {eventTypes.length > 0 && (
            <div className="bs-chip-row" role="group" aria-label="Filter audit events">
              <button
                type="button"
                className={`bs-chip ${eventFilter === 'all' ? 'bs-chip--active' : ''}`}
                onClick={() => setEventFilter('all')}
              >
                All ({auditRecords.length})
              </button>
              {eventTypes.map((type) => (
                <button
                  key={type}
                  type="button"
                  className={`bs-chip ${eventFilter === type ? 'bs-chip--active' : ''}`}
                  onClick={() => setEventFilter(type)}
                >
                  {type}
                </button>
              ))}
            </div>
          )}

          {filteredRecords.length === 0 ? (
            <div className="bs-empty">No audit records match the selected filter.</div>
          ) : (
            <div className="bs-table-wrap">
              <table className="bs-table">
                <thead>
                  <tr>
                    <th>Seq</th>
                    <th>Event</th>
                    <th>Action</th>
                    <th>Decision</th>
                    <th>Outcome</th>
                    <th>Hash</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredRecords.slice(0, 40).map((rec) => (
                    <tr key={rec.seq}>
                      <td>
                        <code>#{rec.seq}</code>
                      </td>
                      <td>
                        <span className="bs-badge">{rec.eventType}</span>
                      </td>
                      <td>
                        <code>{rec.action}</code>
                      </td>
                      <td>{rec.permissionDecision}</td>
                      <td>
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
                      </td>
                      <td>
                        <code className="bs-mono-dim">{rec.hash.slice(0, 10)}…</code>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
