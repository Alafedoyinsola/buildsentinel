import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  ClipboardCheck,
  FileSearch,
  LayoutDashboard,
  Play,
  RefreshCw,
  Shield,
  ShieldAlert,
  SlidersHorizontal,
} from 'lucide-react';
import type {
  ControlRoomStatus,
  InvestigationProgressEvent,
  RemediationProposal,
} from '../../shared/approval';
import type { InvestigationReport } from '../../shared/investigation';
import type { AuditRecord, AuditVerificationResult } from '../../shared/security';
import type { HealthResponse } from '../../shared/types';
import {
  api,
  type FixtureOption,
  type InvestigationSummary,
  type SecurityFindingWithContext,
} from './api';
import { ConfirmDialog } from './components/ConfirmDialog';
import { InvestigationLauncher } from './components/InvestigationLauncher';
import { ToastContainer, type ToastItem } from './components/ToastContainer';
import { AgentActivityView } from './views/AgentActivityView';
import { ApprovalCenterView } from './views/ApprovalCenterView';
import { CommandCenterView } from './views/CommandCenterView';
import { ControlRoomView } from './views/ControlRoomView';
import { IncidentIntelligenceView } from './views/IncidentIntelligenceView';
import { ThreatMonitorView } from './views/ThreatMonitorView';

type NavView = 'command' | 'incidents' | 'threats' | 'activity' | 'approvals' | 'control';

type ActiveDialog =
  | null
  | { type: 'engage_kill_switch' }
  | { type: 'resume_kill_switch' }
  | { type: 'cancel_investigation'; investigationId: string }
  | { type: 'approve_proposal'; proposal: RemediationProposal }
  | { type: 'reject_proposal'; proposal: RemediationProposal };

const NAV_ITEMS: readonly { id: NavView; label: string; icon: typeof LayoutDashboard }[] = [
  { id: 'command', label: 'Command Center', icon: LayoutDashboard },
  { id: 'incidents', label: 'Incident Intelligence', icon: FileSearch },
  { id: 'threats', label: 'Threat & Trust Monitor', icon: ShieldAlert },
  { id: 'activity', label: 'Agent Activity', icon: Activity },
  { id: 'approvals', label: 'Approval Center', icon: ClipboardCheck },
  { id: 'control', label: 'Control Room', icon: SlidersHorizontal },
];

export function App() {
  const [view, setView] = useState<NavView>('command');
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [controlRoom, setControlRoom] = useState<ControlRoomStatus | null>(null);
  const [fixtures, setFixtures] = useState<FixtureOption[]>([]);
  const [investigations, setInvestigations] = useState<InvestigationSummary[]>([]);
  const [selectedReport, setSelectedReport] = useState<InvestigationReport | null>(null);
  const [loadingReport, setLoadingReport] = useState(false);
  const [findings, setFindings] = useState<SecurityFindingWithContext[]>([]);
  const [auditRecords, setAuditRecords] = useState<AuditRecord[]>([]);
  const [auditVerification, setAuditVerification] = useState<AuditVerificationResult | null>(null);
  const [proposals, setProposals] = useState<RemediationProposal[]>([]);
  const [progressEvents, setProgressEvents] = useState<InvestigationProgressEvent[]>([]);

  const [launcherOpen, setLauncherOpen] = useState(false);
  const [launcherRunning, setLauncherRunning] = useState(false);
  const [launcherError, setLauncherError] = useState<string | null>(null);
  const [launcherProgress, setLauncherProgress] = useState<InvestigationProgressEvent[]>([]);

  const [dialog, setDialog] = useState<ActiveDialog>(null);
  const [dialogBusy, setDialogBusy] = useState(false);
  const [verifyingAudit, setVerifyingAudit] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  const pushToast = useCallback((tone: ToastItem['tone'], title: string, detail?: string) => {
    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
    setToasts((prev) => [{ id, tone, title, detail }, ...prev].slice(0, 4));
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 5500);
  }, []);

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const refreshAll = useCallback(async () => {
    setRefreshing(true);
    try {
      const [h, cr, fx, inv, sec, aud, app] = await Promise.all([
        api.getHealth(),
        api.getControlRoom(),
        api.getFixtures(),
        api.listInvestigations(),
        api.getSecurityFindings(),
        api.getAudit(),
        api.listApprovals(),
      ]);
      setHealth(h);
      setControlRoom(cr);
      setFixtures(fx.fixtures);
      setInvestigations(inv.investigations);
      setProgressEvents(inv.recentProgress);
      setFindings(sec.findings);
      setAuditRecords(aud.records);
      setAuditVerification(aud.verification);
      setProposals(app.proposals);
    } catch (err) {
      pushToast(
        'error',
        'Failed to refresh telemetry',
        err instanceof Error ? err.message : 'Backend server unreachable.',
      );
    } finally {
      setRefreshing(false);
    }
  }, [pushToast]);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  // Subscribe to live backend SSE progress events
  useEffect(() => {
    const source = new EventSource('/api/events');
    source.addEventListener('progress', (event) => {
      try {
        const parsed = JSON.parse((event as MessageEvent<string>).data) as InvestigationProgressEvent;
        setProgressEvents((prev) => [parsed, ...prev].slice(0, 60));
        setLauncherProgress((prev) => [...prev, parsed]);
      } catch {
        // Ignore malformed SSE frames
      }
    });
    return () => {
      source.close();
    };
  }, []);

  const openReport = useCallback(
    async (id: string) => {
      setLoadingReport(true);
      setView('incidents');
      try {
        const { report } = await api.getReport(id);
        setSelectedReport(report);
      } catch (err) {
        pushToast(
          'error',
          'Could not load report',
          err instanceof Error ? err.message : 'Unknown error',
        );
      } finally {
        setLoadingReport(false);
      }
    },
    [pushToast],
  );

  const handleStartLive = async (runUrl: string) => {
    setLauncherRunning(true);
    setLauncherError(null);
    setLauncherProgress([]);
    try {
      const res = await api.startLiveInvestigation(runUrl);
      setSelectedReport(res.report);
      await refreshAll();
      pushToast(
        'success',
        res.deduplicated ? 'Returned existing investigation' : 'Live investigation completed',
        `${res.report.workflowSummary.name} (${res.report.hypotheses.length} hypothesis/hypotheses)`,
      );
      setLauncherOpen(false);
      setView('incidents');
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Live investigation failed.';
      setLauncherError(message);
      pushToast('error', 'Live investigation failed', message);
    } finally {
      setLauncherRunning(false);
    }
  };

  const handleStartFixture = async (fixtureId: string) => {
    setLauncherRunning(true);
    setLauncherError(null);
    setLauncherProgress([]);
    try {
      const res = await api.startFixtureInvestigation(fixtureId);
      setSelectedReport(res.report);
      await refreshAll();
      pushToast(
        'success',
        res.deduplicated ? 'Returned cached fixture investigation' : 'Offline fixture analyzed',
        res.report.fixtureLabel ?? fixtureId,
      );
      setLauncherOpen(false);
      setView('incidents');
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Fixture investigation failed.';
      setLauncherError(message);
      pushToast('error', 'Fixture investigation failed', message);
    } finally {
      setLauncherRunning(false);
    }
  };

  const handleVerifyAudit = async () => {
    setVerifyingAudit(true);
    try {
      const { verification } = await api.verifyAudit();
      setAuditVerification(verification);
      await refreshAll();
      pushToast(
        verification.valid ? 'success' : 'error',
        verification.valid ? 'Audit chain verified' : 'Audit chain integrity failure',
        `${verification.recordCount} record(s) checked.`,
      );
    } catch (err) {
      pushToast('error', 'Verification failed', err instanceof Error ? err.message : 'Error');
    } finally {
      setVerifyingAudit(false);
    }
  };

  const handleDialogConfirm = async (inputValue: string) => {
    if (!dialog) return;
    setDialogBusy(true);
    try {
      if (dialog.type === 'engage_kill_switch') {
        await api.engageKillSwitch(inputValue, 'operator');
        pushToast('info', 'Global Kill Switch Engaged', 'All operations and approvals are halted.');
      } else if (dialog.type === 'resume_kill_switch') {
        await api.resumeKillSwitch(inputValue, 'operator');
        pushToast('success', 'Kill Switch Disarmed', 'Read-only operations resumed deliberately.');
      } else if (dialog.type === 'cancel_investigation') {
        await api.cancelInvestigation(dialog.investigationId, inputValue, 'operator');
        pushToast('info', 'Investigation Cancelled', dialog.investigationId);
      } else if (dialog.type === 'approve_proposal') {
        const { proposal } = await api.approveProposal(
          dialog.proposal.id,
          'operator',
          inputValue || undefined,
        );
        pushToast(
          'success',
          'Approval Recorded (Dry-Run Only)',
          `${proposal.title} — write operations remain disabled.`,
        );
      } else if (dialog.type === 'reject_proposal') {
        await api.rejectProposal(dialog.proposal.id, 'operator', inputValue);
        pushToast('info', 'Proposal Rejected', dialog.proposal.title);
      }
      setDialog(null);
      await refreshAll();
    } catch (err) {
      pushToast('error', 'Action failed', err instanceof Error ? err.message : 'Unknown error');
    } finally {
      setDialogBusy(false);
    }
  };

  const killSwitchEngaged = Boolean(health?.securityPosture.killSwitchEngaged);
  const pendingApprovalCount = proposals.filter((p) => p.status === 'pending').length;

  return (
    <div className="bs-shell">
      <div className="bs-layout">
        <aside className="glass-panel bs-sidebar" aria-label="Primary navigation">
          <div className="bs-brand">
            <div className="bs-brand-mark" aria-hidden="true">
              <Shield size={20} strokeWidth={2} />
            </div>
            <div>
              <h1 className="bs-title">BuildSentinel</h1>
              <p className="bs-subtitle">Autonomous Build Intelligence</p>
            </div>
          </div>

          <button
            type="button"
            className="bs-btn bs-btn--primary bs-sidebar-cta"
            onClick={() => {
              setLauncherError(null);
              setLauncherProgress([]);
              setLauncherOpen(true);
            }}
            disabled={killSwitchEngaged}
          >
            <Play size={15} aria-hidden="true" />
            Start Investigation
          </button>

          <nav className="bs-nav">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const isActive = view === item.id;
              const badgeCount =
                item.id === 'approvals'
                  ? pendingApprovalCount
                  : item.id === 'threats'
                    ? findings.length
                    : 0;

              return (
                <button
                  key={item.id}
                  type="button"
                  className={`bs-nav-item ${isActive ? 'bs-nav-item--active' : ''}`}
                  aria-current={isActive ? 'page' : undefined}
                  onClick={() => setView(item.id)}
                >
                  <Icon size={16} aria-hidden="true" />
                  <span>{item.label}</span>
                  {badgeCount > 0 && <span className="bs-nav-badge">{badgeCount}</span>}
                </button>
              );
            })}
          </nav>

          <div className="bs-sidebar-footer">
            <span className={`bs-pill ${killSwitchEngaged ? 'bs-pill--error' : 'bs-pill--ok'}`}>
              <span className="bs-dot" aria-hidden="true" />
              {killSwitchEngaged ? 'KILL SWITCH ENGAGED' : 'READ-ONLY · GUARDED'}
            </span>
          </div>
        </aside>

        <div className="bs-main-col">
          <header className="glass-panel bs-topbar">
            <div className="bs-topbar-title">
              {NAV_ITEMS.find((i) => i.id === view)?.label}
            </div>
            <div className="bs-header-actions">
              <button
                type="button"
                className="bs-btn bs-btn--sm"
                onClick={() => void refreshAll()}
                disabled={refreshing}
              >
                <RefreshCw size={14} aria-hidden="true" />
                {refreshing ? 'Syncing…' : 'Sync'}
              </button>
              {killSwitchEngaged ? (
                <button
                  type="button"
                  className="bs-btn bs-btn--primary bs-btn--sm"
                  onClick={() => setDialog({ type: 'resume_kill_switch' })}
                >
                  Resume Kill Switch
                </button>
              ) : (
                <button
                  type="button"
                  className="bs-btn bs-btn--danger bs-btn--sm"
                  onClick={() => setDialog({ type: 'engage_kill_switch' })}
                >
                  Kill Switch
                </button>
              )}
            </div>
          </header>

          {killSwitchEngaged && (
            <div className="bs-alert bs-alert--banner" role="alert">
              <strong>EMERGENCY KILL SWITCH ENGAGED:</strong> All new investigations, tool calls,
              and remediation approvals are blocked until an operator deliberately resumes
              operations.
            </div>
          )}

          <main className="bs-content">
            {view === 'command' && (
              <CommandCenterView
                health={health}
                controlRoom={controlRoom}
                investigations={investigations}
                proposals={proposals}
                auditRecords={auditRecords}
                onOpenLauncher={() => {
                  setLauncherError(null);
                  setLauncherProgress([]);
                  setLauncherOpen(true);
                }}
                onSelectInvestigation={(id) => void openReport(id)}
                onNavigate={(next) => setView(next)}
              />
            )}

            {view === 'incidents' && (
              <IncidentIntelligenceView
                investigations={investigations}
                selectedReport={selectedReport}
                loadingReport={loadingReport}
                onSelectInvestigation={(id) => void openReport(id)}
                onCancelInvestigation={(id) =>
                  setDialog({ type: 'cancel_investigation', investigationId: id })
                }
                onOpenLauncher={() => {
                  setLauncherError(null);
                  setLauncherProgress([]);
                  setLauncherOpen(true);
                }}
              />
            )}

            {view === 'threats' && <ThreatMonitorView findings={findings} />}

            {view === 'activity' && (
              <AgentActivityView
                progressEvents={progressEvents}
                auditRecords={auditRecords}
                verification={auditVerification}
                onRefresh={() => void refreshAll()}
              />
            )}

            {view === 'approvals' && (
              <ApprovalCenterView
                proposals={proposals}
                killSwitchEngaged={killSwitchEngaged}
                onApprove={(proposal) => setDialog({ type: 'approve_proposal', proposal })}
                onReject={(proposal) => setDialog({ type: 'reject_proposal', proposal })}
              />
            )}

            {view === 'control' && (
              <ControlRoomView
                controlRoom={controlRoom}
                verifyingAudit={verifyingAudit}
                onEngageKillSwitch={() => setDialog({ type: 'engage_kill_switch' })}
                onResumeKillSwitch={() => setDialog({ type: 'resume_kill_switch' })}
                onVerifyAudit={() => void handleVerifyAudit()}
                onRefresh={() => void refreshAll()}
              />
            )}
          </main>
        </div>
      </div>

      <InvestigationLauncher
        open={launcherOpen}
        fixtures={fixtures}
        killSwitchEngaged={killSwitchEngaged}
        running={launcherRunning}
        liveProgress={launcherProgress}
        errorMessage={launcherError}
        onClose={() => setLauncherOpen(false)}
        onStartLive={(url) => void handleStartLive(url)}
        onStartFixture={(id) => void handleStartFixture(id)}
      />

      <ConfirmDialog
        open={dialog !== null}
        title={
          dialog?.type === 'engage_kill_switch'
            ? 'Engage Global Kill Switch'
            : dialog?.type === 'resume_kill_switch'
              ? 'Deliberately Resume Operations'
              : dialog?.type === 'cancel_investigation'
                ? 'Cancel & Block Investigation'
                : dialog?.type === 'approve_proposal'
                  ? 'Approve Remediation (Dry-Run Only)'
                  : 'Reject Remediation Proposal'
        }
        description={
          dialog?.type === 'engage_kill_switch'
            ? 'This will immediately abort active operations, block all new tool calls, and block pending remediation approvals.'
            : dialog?.type === 'resume_kill_switch'
              ? 'Enter the exact confirmation phrase CONFIRM_RESUME_BUILDSENTINEL to resume read-only operations.'
              : dialog?.type === 'cancel_investigation'
                ? `Cancel ${dialog.investigationId} and block any pending approvals tied to it.`
                : dialog?.type === 'approve_proposal'
                  ? `Record human approval for "${dialog.proposal.title}". Write operations remain disabled by default and will NOT execute on GitHub.`
                  : `Reject "${dialog?.type === 'reject_proposal' ? dialog.proposal.title : ''}" and log the reason to the audit trail.`
        }
        confirmLabel={
          dialog?.type === 'engage_kill_switch'
            ? 'Engage Kill Switch'
            : dialog?.type === 'resume_kill_switch'
              ? 'Resume Operations'
              : dialog?.type === 'cancel_investigation'
                ? 'Cancel Investigation'
                : dialog?.type === 'approve_proposal'
                  ? 'Confirm Dry-Run Approval'
                  : 'Reject Proposal'
        }
        tone={
          dialog?.type === 'engage_kill_switch' ||
          dialog?.type === 'cancel_investigation' ||
          dialog?.type === 'reject_proposal'
            ? 'danger'
            : 'primary'
        }
        inputLabel={
          dialog?.type === 'engage_kill_switch'
            ? 'Reason for emergency stop'
            : dialog?.type === 'resume_kill_switch'
              ? 'Confirmation phrase (CONFIRM_RESUME_BUILDSENTINEL)'
              : dialog?.type === 'cancel_investigation'
                ? 'Cancellation reason'
                : dialog?.type === 'reject_proposal'
                  ? 'Rejection reason'
                  : undefined
        }
        inputPlaceholder={
          dialog?.type === 'resume_kill_switch'
            ? 'CONFIRM_RESUME_BUILDSENTINEL'
            : 'Enter operator reason…'
        }
        expectedValue={
          dialog?.type === 'resume_kill_switch' ? 'CONFIRM_RESUME_BUILDSENTINEL' : undefined
        }
        busy={dialogBusy}
        onCancel={() => setDialog(null)}
        onConfirm={(val) => void handleDialogConfirm(val)}
      />

      <ToastContainer toasts={toasts} onDismiss={dismissToast} />
    </div>
  );
}
