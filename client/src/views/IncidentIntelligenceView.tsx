import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  FileCheck2,
  GitBranch,
  Lightbulb,
  Search,
  ShieldAlert,
  XCircle,
} from 'lucide-react';
import type { InvestigationReport } from '../../../shared/investigation';
import type { InvestigationSummary } from '../api';

interface IncidentIntelligenceViewProps {
  readonly investigations: readonly InvestigationSummary[];
  readonly selectedReport: InvestigationReport | null;
  readonly loadingReport: boolean;
  readonly onSelectInvestigation: (id: string) => void;
  readonly onCancelInvestigation: (id: string) => void;
  readonly onOpenLauncher: () => void;
}

export function IncidentIntelligenceView({
  investigations,
  selectedReport,
  loadingReport,
  onSelectInvestigation,
  onCancelInvestigation,
  onOpenLauncher,
}: IncidentIntelligenceViewProps) {
  const [search, setSearch] = useState('');
  const [originFilter, setOriginFilter] = useState<'all' | 'live' | 'fixture'>('all');

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return investigations.filter((item) => {
      if (originFilter === 'live' && item.isFixture) return false;
      if (originFilter === 'fixture' && !item.isFixture) return false;
      if (!q) return true;
      return (
        item.workflowName.toLowerCase().includes(q) ||
        item.repoFullName.toLowerCase().includes(q) ||
        item.investigationId.toLowerCase().includes(q)
      );
    });
  }, [investigations, search, originFilter]);

  return (
    <div className="bs-grid">
      <aside className="glass-panel bs-card bs-col-4">
        <div className="bs-card-head">
          <h2 className="bs-card-title">Investigations</h2>
          <button type="button" className="bs-btn bs-btn--primary bs-btn--sm" onClick={onOpenLauncher}>
            New
          </button>
        </div>

        <div className="bs-filter-bar">
          <div className="bs-search-wrap">
            <Search size={14} aria-hidden="true" />
            <input
              type="search"
              className="bs-input bs-input--search"
              placeholder="Filter repo or workflow…"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              aria-label="Filter investigations"
            />
          </div>
          <div className="bs-chip-row" role="group" aria-label="Filter by source">
            {(['all', 'live', 'fixture'] as const).map((mode) => (
              <button
                key={mode}
                type="button"
                className={`bs-chip ${originFilter === mode ? 'bs-chip--active' : ''}`}
                onClick={() => setOriginFilter(mode)}
              >
                {mode === 'all' ? 'All' : mode === 'live' ? 'Live GitHub' : 'Offline Fixtures'}
              </button>
            ))}
          </div>
        </div>

        {filtered.length === 0 ? (
          <div className="bs-empty">No matching investigations.</div>
        ) : (
          <ul className="bs-list bs-list--selectable">
            {filtered.map((item) => {
              const isSelected = selectedReport?.investigationId === item.investigationId;
              return (
                <li key={item.investigationId}>
                  <button
                    type="button"
                    className={`bs-select-row ${isSelected ? 'bs-select-row--active' : ''}`}
                    onClick={() => onSelectInvestigation(item.investigationId)}
                  >
                    <div className="bs-list-title-row">
                      <span className="bs-list-title">{item.workflowName}</span>
                      <span
                        className={`bs-badge ${item.isFixture ? 'bs-badge--fixture' : 'bs-badge--live'}`}
                      >
                        {item.isFixture ? 'FIXTURE' : 'LIVE'}
                      </span>
                    </div>
                    <div className="bs-list-meta">
                      <code>{item.repoFullName}</code> · #{item.runId} ·{' '}
                      {item.conclusion ?? item.status}
                    </div>
                  </button>
                </li>
              );
            })}
          </ul>
        )}
      </aside>

      <section className="bs-col-8 bs-stack">
        {loadingReport ? (
          <div className="glass-panel bs-card bs-empty">Loading investigation report…</div>
        ) : !selectedReport ? (
          <div className="glass-panel bs-card bs-empty">
            Select an investigation on the left or launch a new one to inspect verified evidence and
            root-cause hypotheses.
          </div>
        ) : (
          <>
            <div className="glass-panel bs-card">
              <div className="bs-card-head">
                <div>
                  <div className="bs-list-title-row">
                    <h2 className="bs-card-title">{selectedReport.workflowSummary.name}</h2>
                    {selectedReport.isFixture ? (
                      <span className="bs-badge bs-badge--fixture">
                        OFFLINE FIXTURE (NOT LIVE GITHUB)
                      </span>
                    ) : (
                      <span className="bs-badge bs-badge--live">LIVE GITHUB EVIDENCE</span>
                    )}
                    <span className="bs-badge">{selectedReport.analysisEngine}</span>
                  </div>
                  <p className="bs-note">
                    <GitBranch size={12} aria-hidden="true" />{' '}
                    <code>
                      {selectedReport.identity.owner}/{selectedReport.identity.repo}
                    </code>{' '}
                    · Run #{selectedReport.identity.runId} (attempt{' '}
                    {selectedReport.identity.attempt}) · Conclusion:{' '}
                    <strong>{selectedReport.workflowSummary.conclusion ?? 'unknown'}</strong> ·{' '}
                    {selectedReport.workflowSummary.failedJobCount} failed job(s),{' '}
                    {selectedReport.workflowSummary.failedStepCount} failed step(s)
                  </p>
                </div>

                <div className="bs-header-actions">
                  {selectedReport.workflowSummary.htmlUrl && (
                    <a
                      href={selectedReport.workflowSummary.htmlUrl}
                      target="_blank"
                      rel="noreferrer"
                      className="bs-btn bs-btn--sm"
                    >
                      GitHub Run <ExternalLink size={13} aria-hidden="true" />
                    </a>
                  )}
                  <button
                    type="button"
                    className="bs-btn bs-btn--sm bs-btn--danger"
                    onClick={() => onCancelInvestigation(selectedReport.investigationId)}
                  >
                    <XCircle size={13} aria-hidden="true" />
                    Cancel / Block
                  </button>
                </div>
              </div>

              {selectedReport.injectionFindings.length > 0 && (
                <div className="bs-alert" role="alert">
                  <ShieldAlert size={15} aria-hidden="true" />{' '}
                  <strong>{selectedReport.injectionFindings.length} prompt-injection alert(s)</strong>{' '}
                  detected in untrusted content. Untrusted directives were quarantined and never
                  executed.
                </div>
              )}

              {selectedReport.insufficientEvidence && (
                <div className="bs-warn-banner" role="status">
                  <AlertTriangle size={15} aria-hidden="true" />{' '}
                  <strong>Insufficient Evidence:</strong>{' '}
                  {selectedReport.insufficientEvidenceReason}
                </div>
              )}
            </div>

            <div className="bs-grid">
              <div className="glass-panel bs-card bs-col-6">
                <div className="bs-card-head">
                  <h3 className="bs-card-title">
                    <FileCheck2 size={16} aria-hidden="true" />
                    Verified Evidence ({selectedReport.verifiedEvidence.length})
                  </h3>
                  <span className="bs-badge bs-badge--ok">OBSERVED FACTS</span>
                </div>

                <ul className="bs-evidence-list">
                  {selectedReport.verifiedEvidence.map((ev) => (
                    <li key={ev.id} className="bs-evidence-item">
                      <div className="bs-evidence-head">
                        <code className="bs-ev-id">{ev.id}</code>
                        <span className="bs-badge">{ev.source}</span>
                        {ev.exitCode !== undefined && (
                          <span className="bs-badge bs-badge--danger">exit {ev.exitCode}</span>
                        )}
                      </div>
                      <p className="bs-evidence-text">{ev.summary}</p>
                      <div className="bs-evidence-ref">
                        Ref: <code>{ev.reference}</code>
                      </div>
                    </li>
                  ))}
                </ul>
              </div>

              <div className="glass-panel bs-card bs-col-6">
                <div className="bs-card-head">
                  <h3 className="bs-card-title">
                    <Lightbulb size={16} aria-hidden="true" />
                    Root Cause Hypotheses ({selectedReport.hypotheses.length})
                  </h3>
                  <span className="bs-badge bs-badge--warn">INFERRED</span>
                </div>

                {selectedReport.hypotheses.length === 0 ? (
                  <div className="bs-empty">
                    {selectedReport.workflowSummary.conclusion === 'success' ? (
                      <>
                        <CheckCircle2 size={16} aria-hidden="true" /> Workflow succeeded — no
                        failure hypotheses generated.
                      </>
                    ) : (
                      'No deterministic root-cause hypotheses could be established from available logs.'
                    )}
                  </div>
                ) : (
                  <ul className="bs-evidence-list">
                    {selectedReport.hypotheses.map((hyp) => (
                      <li key={hyp.id} className="bs-evidence-item">
                        <div className="bs-evidence-head">
                          <span className="bs-rank">#{hyp.rank}</span>
                          <strong>{hyp.title}</strong>
                          <span
                            className={`bs-badge ${
                              hyp.confidence === 'high'
                                ? 'bs-badge--ok'
                                : hyp.confidence === 'medium'
                                  ? 'bs-badge--warn'
                                  : 'bs-badge--danger'
                            }`}
                          >
                            {hyp.confidence.toUpperCase()} ({hyp.confidenceScore}%)
                          </span>
                        </div>
                        <p className="bs-evidence-text">{hyp.summary}</p>
                        <p className="bs-note">{hyp.confidenceRationale}</p>
                        <div className="bs-evidence-ref">
                          Supporting Evidence:{' '}
                          {hyp.supportingEvidenceIds.map((id) => (
                            <code key={id} className="bs-ev-chip">
                              {id}
                            </code>
                          ))}
                        </div>
                        <div className="bs-remediation-box">
                          <div className="bs-remediation-title">Recommended Remediation</div>
                          {hyp.remediationSteps.map((step) => (
                            <div key={step.title} className="bs-remediation-step">
                              <div className="bs-list-title-row">
                                <span>{step.title}</span>
                                <span
                                  className={`bs-badge ${
                                    step.riskLevel === 'requires_human_approval'
                                      ? 'bs-badge--warn'
                                      : 'bs-badge--ok'
                                  }`}
                                >
                                  {step.riskLevel === 'requires_human_approval'
                                    ? 'APPROVAL REQUIRED'
                                    : 'SAFE LOCAL'}
                                </span>
                              </div>
                              <p className="bs-note">{step.action}</p>
                              {step.commandOrHint && (
                                <code className="bs-cmd">{step.commandOrHint}</code>
                              )}
                            </div>
                          ))}
                        </div>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          </>
        )}
      </section>
    </div>
  );
}
