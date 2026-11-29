import type {
  ControlRoomStatus,
  InvestigationProgressEvent,
  RemediationProposal,
} from '../../shared/approval';
import type {
  InvestigationReport,
  ReportedInjectionFinding,
} from '../../shared/investigation';
import type {
  AuditRecord,
  AuditVerificationResult,
  KillSwitchSnapshot,
} from '../../shared/security';
import type { HealthResponse } from '../../shared/types';

export interface FixtureOption {
  readonly id: string;
  readonly label: string;
  readonly description: string;
  readonly scenario: 'failed' | 'successful' | 'malformed' | 'adversarial';
}

export interface InvestigationSummary {
  readonly investigationId: string;
  readonly evidenceOrigin: InvestigationReport['evidenceOrigin'];
  readonly isFixture: boolean;
  readonly fixtureLabel?: string;
  readonly workflowName: string;
  readonly conclusion: string | null;
  readonly status: 'in_progress' | 'completed' | 'failed' | 'cancelled';
  readonly generatedAt: string;
  readonly failedJobCount: number;
  readonly hypothesisCount: number;
  readonly injectionFindingCount: number;
  readonly insufficientEvidence: boolean;
  readonly repoFullName: string;
  readonly runId: number;
  readonly attempt: number;
}

export type SecurityFindingWithContext = ReportedInjectionFinding & {
  readonly investigationId: string;
  readonly isFixture: boolean;
};

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const response = await fetch(url, {
    ...init,
    headers: {
      Accept: 'application/json',
      ...(init?.body ? { 'Content-Type': 'application/json' } : {}),
      ...init?.headers,
    },
  });

  const data = (await response.json().catch(() => ({}))) as { message?: string; error?: string };
  if (!response.ok) {
    throw new Error(data.message ?? `Request failed with HTTP ${response.status}`);
  }
  return data as T;
}

export const api = {
  getHealth: () => requestJson<HealthResponse>('/api/health'),
  getControlRoom: () => requestJson<ControlRoomStatus>('/api/control-room'),
  getFixtures: () => requestJson<{ isFixture: true; fixtures: FixtureOption[] }>('/api/fixtures'),
  listInvestigations: () =>
    requestJson<{
      investigations: InvestigationSummary[];
      recentProgress: InvestigationProgressEvent[];
    }>('/api/investigations'),
  getReport: (id: string) =>
    requestJson<{ report: InvestigationReport }>(`/api/investigations/${encodeURIComponent(id)}`),
  startLiveInvestigation: (runUrl: string) =>
    requestJson<{ investigationId: string; deduplicated: boolean; report: InvestigationReport }>(
      '/api/investigations/live',
      { method: 'POST', body: JSON.stringify({ runUrl }) },
    ),
  startFixtureInvestigation: (fixtureId: string) =>
    requestJson<{ investigationId: string; deduplicated: boolean; report: InvestigationReport }>(
      '/api/investigations/fixture',
      { method: 'POST', body: JSON.stringify({ fixtureId }) },
    ),
  cancelInvestigation: (id: string, reason: string, actor = 'operator') =>
    requestJson<{ investigationId: string; cancelled: boolean }>(
      `/api/investigations/${encodeURIComponent(id)}/cancel`,
      { method: 'POST', body: JSON.stringify({ reason, actor }) },
    ),
  getSecurityFindings: () =>
    requestJson<{ findings: SecurityFindingWithContext[] }>('/api/security/findings'),
  getAudit: (eventType?: string) => {
    const query = eventType ? `?eventType=${encodeURIComponent(eventType)}` : '';
    return requestJson<{ records: AuditRecord[]; verification: AuditVerificationResult }>(
      `/api/audit${query}`,
    );
  },
  verifyAudit: () =>
    requestJson<{ verification: AuditVerificationResult }>('/api/audit/verify', { method: 'POST' }),
  listApprovals: () =>
    requestJson<{ writeOperationsEnabled: false; proposals: RemediationProposal[] }>(
      '/api/approvals',
    ),
  approveProposal: (id: string, actor: string, note?: string) =>
    requestJson<{ proposal: RemediationProposal }>(
      `/api/approvals/${encodeURIComponent(id)}/approve`,
      { method: 'POST', body: JSON.stringify({ actor, note }) },
    ),
  rejectProposal: (id: string, actor: string, reason: string) =>
    requestJson<{ proposal: RemediationProposal }>(
      `/api/approvals/${encodeURIComponent(id)}/reject`,
      { method: 'POST', body: JSON.stringify({ actor, reason }) },
    ),
  engageKillSwitch: (reason: string, actor: string) =>
    requestJson<{ killSwitch: KillSwitchSnapshot }>('/api/kill-switch/engage', {
      method: 'POST',
      body: JSON.stringify({ reason, actor }),
    }),
  resumeKillSwitch: (confirmationPhrase: string, actor: string) =>
    requestJson<{ killSwitch: KillSwitchSnapshot }>('/api/kill-switch/resume', {
      method: 'POST',
      body: JSON.stringify({ confirmationPhrase, actor }),
    }),
};
