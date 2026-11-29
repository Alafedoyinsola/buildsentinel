import { useState } from 'react';
import { CheckCircle2, Circle, FlaskConical, GitBranch, Loader2, Play, X } from 'lucide-react';
import type {
  InvestigationProgressEvent,
  InvestigationProgressStage,
} from '../../../shared/approval';
import type { FixtureOption } from '../api';

const PIPELINE_STAGES: readonly { id: InvestigationProgressStage; label: string }[] = [
  { id: 'validating_target', label: '1. Validating target' },
  { id: 'collecting_evidence', label: '2. Collecting workflow evidence' },
  { id: 'inspecting_jobs', label: '3. Inspecting failed jobs and steps' },
  { id: 'checking_suspicious_content', label: '4. Checking for suspicious content' },
  { id: 'analyzing_root_causes', label: '5. Analyzing root causes' },
  { id: 'preparing_remediation', label: '6. Preparing remediation recommendations' },
];

interface InvestigationLauncherProps {
  readonly open: boolean;
  readonly fixtures: readonly FixtureOption[];
  readonly killSwitchEngaged: boolean;
  readonly running: boolean;
  readonly liveProgress: readonly InvestigationProgressEvent[];
  readonly errorMessage: string | null;
  readonly onClose: () => void;
  readonly onStartLive: (runUrl: string) => void;
  readonly onStartFixture: (fixtureId: string) => void;
}

export function InvestigationLauncher({
  open,
  fixtures,
  killSwitchEngaged,
  running,
  liveProgress,
  errorMessage,
  onClose,
  onStartLive,
  onStartFixture,
}: InvestigationLauncherProps) {
  const [tab, setTab] = useState<'live' | 'fixture'>('fixture');
  const [runUrl, setRunUrl] = useState('');
  const [selectedFixture, setSelectedFixture] = useState(fixtures[0]?.id ?? 'failed-ts-build');

  if (!open) {
    return null;
  }

  const reachedStages = new Set(liveProgress.map((e) => e.stage));
  const latestEvent = liveProgress[liveProgress.length - 1];

  return (
    <div
      className="bs-modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="launcher-title"
    >
      <div className="glass-panel bs-modal">
        <div className="bs-modal-head">
          <h2 id="launcher-title" className="bs-card-title">
            <Play size={16} aria-hidden="true" />
            Start Incident Investigation
          </h2>
          <button
            type="button"
            className="bs-icon-btn"
            onClick={onClose}
            disabled={running}
            aria-label="Close launcher"
          >
            <X size={16} />
          </button>
        </div>

        <div className="bs-tabs" role="tablist" aria-label="Investigation source">
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'live'}
            className={`bs-tab ${tab === 'live' ? 'bs-tab--active' : ''}`}
            onClick={() => setTab('live')}
            disabled={running}
          >
            <GitBranch size={14} aria-hidden="true" />
            Live GitHub Run (Read-Only)
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'fixture'}
            className={`bs-tab ${tab === 'fixture' ? 'bs-tab--active' : ''}`}
            onClick={() => setTab('fixture')}
            disabled={running}
          >
            <FlaskConical size={14} aria-hidden="true" />
            Offline Fixture
          </button>
        </div>

        {killSwitchEngaged && (
          <div className="bs-alert" role="alert">
            Kill switch is engaged. New investigations are blocked until an operator deliberately
            resumes operations in the Control Room.
          </div>
        )}

        {errorMessage && (
          <div className="bs-alert" role="alert">
            {errorMessage}
          </div>
        )}

        {tab === 'live' ? (
          <div className="bs-field">
            <label htmlFor="live-run-url" className="bs-label">
              GitHub Actions Workflow Run URL
            </label>
            <input
              id="live-run-url"
              type="url"
              className="bs-input"
              placeholder="https://github.com/owner/repo/actions/runs/123456789"
              value={runUrl}
              onChange={(e) => setRunUrl(e.target.value)}
              disabled={running || killSwitchEngaged}
            />
            <p className="bs-note">
              Uses your authenticated local GitHub CLI session in read-only mode. Credentials stay
              in backend memory and are never exposed to the browser.
            </p>
          </div>
        ) : (
          <div className="bs-field">
            <label htmlFor="fixture-select" className="bs-label">
              Select Offline Fixture Scenario (Clearly Labeled — Not Live GitHub Data)
            </label>
            <select
              id="fixture-select"
              className="bs-select"
              value={selectedFixture}
              onChange={(e) => setSelectedFixture(e.target.value)}
              disabled={running || killSwitchEngaged}
            >
              {fixtures.map((f) => (
                <option key={f.id} value={f.id}>
                  {f.label}
                </option>
              ))}
            </select>
            {fixtures.find((f) => f.id === selectedFixture) && (
              <p className="bs-note">
                {fixtures.find((f) => f.id === selectedFixture)?.description}
              </p>
            )}
          </div>
        )}

        {liveProgress.length > 0 && (
          <div className="bs-pipeline" aria-live="polite">
            <div className="bs-pipeline-title">Backend Execution Progress</div>
            <ul className="bs-pipeline-list">
              {PIPELINE_STAGES.map((stage) => {
                const isDone =
                  reachedStages.has('completed') ||
                  (reachedStages.has(stage.id) && latestEvent?.stage !== stage.id);
                const isActive = running && latestEvent?.stage === stage.id;
                return (
                  <li
                    key={stage.id}
                    className={`bs-pipeline-item ${isDone ? 'bs-pipeline-item--done' : isActive ? 'bs-pipeline-item--active' : ''}`}
                  >
                    {isDone ? (
                      <CheckCircle2 size={14} aria-hidden="true" />
                    ) : isActive ? (
                      <Loader2 size={14} className="bs-spin" aria-hidden="true" />
                    ) : (
                      <Circle size={14} aria-hidden="true" />
                    )}
                    <span>{stage.label}</span>
                  </li>
                );
              })}
            </ul>
            {latestEvent && <div className="bs-pipeline-msg">{latestEvent.message}</div>}
          </div>
        )}

        <div className="bs-modal-actions">
          <button type="button" className="bs-btn" onClick={onClose} disabled={running}>
            Close
          </button>
          {tab === 'live' ? (
            <button
              type="button"
              className="bs-btn bs-btn--primary"
              onClick={() => onStartLive(runUrl.trim())}
              disabled={running || killSwitchEngaged || !runUrl.trim()}
            >
              {running ? 'Investigating…' : 'Run Live Investigation'}
            </button>
          ) : (
            <button
              type="button"
              className="bs-btn bs-btn--primary"
              onClick={() => onStartFixture(selectedFixture)}
              disabled={running || killSwitchEngaged || !selectedFixture}
            >
              {running ? 'Investigating…' : 'Run Fixture Investigation'}
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
