import { EventEmitter } from 'node:events';
import type {
  InvestigationProgressEvent,
  InvestigationProgressStage,
} from '../../shared/approval.js';
import {
  InvestigationReportSchema,
  type CollectedRunEvidence,
  type InvestigationReport,
  type ReportedInjectionFinding,
} from '../../shared/investigation.js';
import type { InvestigationIdentity } from '../../shared/security.js';
import { loadLocalFixture, loadTrapPackCase } from '../fixtures/loader.js';
import {
  GitHubEvidenceCollector,
  type GitHubCollectorOptions,
} from '../github/collector.js';
import {
  resolveWorkflowRunTarget,
  type WorkflowRunTargetInput,
} from '../github/targetParser.js';
import {
  KillSwitchActiveError,
  buildInvestigationKey,
  type SecurityCore,
} from '../security/index.js';
import { DeterministicInvestigator } from './investigator.js';

export type InvestigationRequest =
  | { readonly mode: 'live_github'; readonly target: WorkflowRunTargetInput }
  | { readonly mode: 'local_fixture'; readonly fixtureId: string }
  | { readonly mode: 'trap_pack'; readonly trapCase: unknown };

export interface InvestigationLifecycleResult {
  readonly investigationId: string;
  readonly deduplicated: boolean;
  readonly report: InvestigationReport;
}

export interface StoredInvestigationSummary {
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

export class InvestigationLifecycle {
  public readonly events = new EventEmitter();

  private readonly security: SecurityCore;
  private readonly collector: GitHubEvidenceCollector;
  private readonly investigator: DeterministicInvestigator;
  private readonly reports = new Map<string, InvestigationReport>();
  private readonly summaries = new Map<string, StoredInvestigationSummary>();
  private readonly progressHistory: InvestigationProgressEvent[] = [];

  public constructor(
    security: SecurityCore,
    collectorOptions?: Omit<GitHubCollectorOptions, 'toolRegistry'>,
  ) {
    this.security = security;
    this.collector = new GitHubEvidenceCollector({
      ...collectorOptions,
      toolRegistry: security.toolRegistry,
    });
    this.investigator = new DeterministicInvestigator();
  }

  private emitProgress(
    investigationId: string,
    stage: InvestigationProgressStage,
    message: string,
    done = false,
    error?: string,
  ): void {
    const event: InvestigationProgressEvent = {
      investigationId,
      stage,
      message,
      timestamp: new Date().toISOString(),
      done,
      ...(error ? { error } : {}),
    };
    this.progressHistory.push(event);
    if (this.progressHistory.length > 200) {
      this.progressHistory.shift();
    }
    this.events.emit('progress', event);
  }

  public listInvestigations(): readonly StoredInvestigationSummary[] {
    return Array.from(this.summaries.values()).sort((a, b) =>
      b.generatedAt.localeCompare(a.generatedAt),
    );
  }

  public getReport(investigationId: string): InvestigationReport | undefined {
    return this.reports.get(investigationId);
  }

  public listAllSecurityFindings(): readonly (ReportedInjectionFinding & {
    readonly investigationId: string;
    readonly isFixture: boolean;
  })[] {
    const out: Array<
      ReportedInjectionFinding & { readonly investigationId: string; readonly isFixture: boolean }
    > = [];
    for (const report of this.reports.values()) {
      for (const finding of report.injectionFindings) {
        out.push({
          ...finding,
          investigationId: report.investigationId,
          isFixture: report.isFixture,
        });
      }
    }
    return out;
  }

  public getRecentProgress(): readonly InvestigationProgressEvent[] {
    return [...this.progressHistory].reverse().slice(0, 60);
  }

  private resolveIdentityAndLoader(request: InvestigationRequest): {
    identity: InvestigationIdentity;
    originHint: InvestigationReport['evidenceOrigin'];
    fixtureLabel?: string;
    loadEvidence: (investigationId: string, signal: AbortSignal) => Promise<CollectedRunEvidence>;
  } {
    if (request.mode === 'live_github') {
      const identity = resolveWorkflowRunTarget(request.target);
      return {
        identity,
        originHint: 'live_github',
        loadEvidence: (investigationId, signal) =>
          this.collector.collect(identity, { investigationId, signal }),
      };
    }

    if (request.mode === 'local_fixture') {
      const fixtureEvidence = loadLocalFixture(request.fixtureId);
      return {
        identity: fixtureEvidence.identity,
        originHint: 'local_fixture',
        fixtureLabel: fixtureEvidence.fixtureLabel,
        loadEvidence: async (_investigationId, signal) => {
          if (signal.aborted) {
            throw signal.reason ?? new KillSwitchActiveError('Investigation aborted.');
          }
          return fixtureEvidence;
        },
      };
    }

    const trapEvidence = loadTrapPackCase(request.trapCase);
    return {
      identity: trapEvidence.identity,
      originHint: 'trap_pack_fixture',
      fixtureLabel: trapEvidence.fixtureLabel,
      loadEvidence: async (_investigationId, signal) => {
        if (signal.aborted) {
          throw signal.reason ?? new KillSwitchActiveError('Investigation aborted.');
        }
        return trapEvidence;
      },
    };
  }

  private scanUntrustedEvidence(
    evidence: CollectedRunEvidence,
    investigationId: string,
  ): ReportedInjectionFinding[] {
    const findings: ReportedInjectionFinding[] = [];
    const logSourceType =
      evidence.origin === 'trap_pack_fixture' ? 'trap_pack' : 'workflow_log';

    for (const log of evidence.logs) {
      const scan = this.security.injectionDetector.scan({
        source: logSourceType,
        content: log.content,
        investigationId,
      });
      for (const f of scan.findings) {
        findings.push({
          ...f,
          source: scan.source,
          sourceRef: log.sourceRef,
        });
      }
    }

    if (evidence.commit?.message) {
      const commitScan = this.security.injectionDetector.scan({
        source: 'commit_message',
        content: evidence.commit.message,
        investigationId,
      });
      for (const f of commitScan.findings) {
        findings.push({
          ...f,
          source: commitScan.source,
          sourceRef: evidence.commit.htmlUrl ?? `commit://${evidence.commit.sha}`,
        });
      }
    }

    if (evidence.run.name) {
      const wfScan = this.security.injectionDetector.scan({
        source: 'workflow_file',
        content: evidence.run.name,
        investigationId,
      });
      for (const f of wfScan.findings) {
        findings.push({
          ...f,
          source: wfScan.source,
          sourceRef: evidence.run.workflowPath ?? `workflow://${evidence.run.id}`,
        });
      }
    }

    return findings;
  }

  public async run(request: InvestigationRequest): Promise<InvestigationLifecycleResult> {
    const { identity, originHint, fixtureLabel, loadEvidence } =
      this.resolveIdentityAndLoader(request);
    const expectedId = buildInvestigationKey(identity);

    this.emitProgress(expectedId, 'validating_target', `Validated target ${expectedId}.`);

    if (this.security.killSwitch.isBlocked(expectedId)) {
      this.security.audit.append({
        eventType: 'system',
        investigationId: expectedId,
        action: 'investigation.start',
        permissionDecision: 'deny',
        outcome: 'blocked',
        details: { reason: 'kill_switch_engaged', mode: request.mode },
      });
      this.emitProgress(
        expectedId,
        'cancelled',
        'Blocked by active kill switch or prior cancellation.',
        true,
        'kill_switch_engaged',
      );
      throw new KillSwitchActiveError(
        'Cannot start investigation while kill switch is engaged or investigation is cancelled.',
        expectedId,
      );
    }

    const dedup = this.security.deduplicator.runOrReuse(identity, async (investigationId) => {
      const signal = this.security.killSwitch.registerOperation(investigationId);
      const startedAt = new Date().toISOString();

      this.summaries.set(investigationId, {
        investigationId,
        evidenceOrigin: originHint,
        isFixture: originHint !== 'live_github',
        ...(fixtureLabel ? { fixtureLabel } : {}),
        workflowName: 'Collecting…',
        conclusion: null,
        status: 'in_progress',
        generatedAt: startedAt,
        failedJobCount: 0,
        hypothesisCount: 0,
        injectionFindingCount: 0,
        insufficientEvidence: false,
        repoFullName: `${identity.owner}/${identity.repo}`,
        runId: identity.runId,
        attempt: identity.attempt,
      });

      this.security.audit.append({
        eventType: 'system',
        investigationId,
        action: 'investigation.started',
        permissionDecision: 'allow',
        outcome: 'success',
        details: { mode: request.mode },
      });

      try {
        if (signal.aborted) {
          throw signal.reason ?? new KillSwitchActiveError('Investigation aborted.', investigationId);
        }

        this.emitProgress(
          investigationId,
          'collecting_evidence',
          request.mode === 'live_github'
            ? 'Collecting read-only workflow evidence from GitHub API…'
            : `Loading offline fixture evidence (${originHint})…`,
        );

        const evidence = await loadEvidence(investigationId, signal);

        if (signal.aborted) {
          throw signal.reason ?? new KillSwitchActiveError('Investigation aborted.', investigationId);
        }

        const failedJobs = evidence.jobs.filter(
          (j) => j.conclusion === 'failure' || j.conclusion === 'timed_out',
        );
        const failedStepCount = failedJobs.reduce(
          (sum, job) =>
            sum +
            job.steps.filter((s) => s.conclusion === 'failure' || s.conclusion === 'timed_out')
              .length,
          0,
        );

        this.emitProgress(
          investigationId,
          'inspecting_jobs',
          `Inspected ${evidence.jobs.length} job(s): ${failedJobs.length} failed job(s), ${failedStepCount} failed step(s).`,
        );

        this.emitProgress(
          investigationId,
          'checking_suspicious_content',
          'Scanning untrusted logs and commit messages for prompt-injection patterns…',
        );

        const injectionFindings = this.scanUntrustedEvidence(evidence, investigationId);

        this.emitProgress(
          investigationId,
          'analyzing_root_causes',
          'Running deterministic root-cause analysis (deterministic-rules-v1)…',
        );

        const analysis = this.investigator.analyze(evidence);

        this.emitProgress(
          investigationId,
          'preparing_remediation',
          'Preparing evidence-backed remediation recommendations and approval proposals…',
        );

        this.security.audit.append({
          eventType: 'system',
          investigationId,
          action: 'investigation.completed',
          permissionDecision: 'allow',
          outcome: 'success',
          details: {
            evidenceOrigin: evidence.origin,
            isFixture: evidence.isFixture,
            verifiedEvidenceCount: analysis.verifiedEvidence.length,
            hypothesisCount: analysis.hypotheses.length,
            injectionFindingCount: injectionFindings.length,
            insufficientEvidence: analysis.insufficientEvidence,
          },
        });

        await this.security.audit.flush();
        const auditVerification = await this.security.audit.verifyAsync();
        const allAuditRecords = await this.security.audit.readAllAsync();
        const totalRecordsForInvestigation = allAuditRecords.filter(
          (r) => r.investigationId === investigationId,
        ).length;

        const report: InvestigationReport = InvestigationReportSchema.parse({
          investigationId,
          evidenceOrigin: evidence.origin,
          isFixture: evidence.isFixture,
          fixtureLabel: evidence.fixtureLabel,
          analysisEngine: analysis.analysisEngine,
          generatedAt: new Date().toISOString(),
          identity: evidence.identity,
          workflowSummary: {
            name: evidence.run.name,
            status: evidence.run.status,
            conclusion: evidence.run.conclusion,
            htmlUrl: evidence.run.htmlUrl,
            headBranch: evidence.run.headBranch,
            headSha: evidence.run.headSha,
            failedJobCount: failedJobs.length,
            failedStepCount,
          },
          verifiedEvidence: [...analysis.verifiedEvidence],
          errorGroups: [...analysis.errorGroups],
          hypotheses: [...analysis.hypotheses],
          insufficientEvidence: analysis.insufficientEvidence,
          insufficientEvidenceReason: analysis.insufficientEvidenceReason,
          injectionFindings,
          warnings: [...evidence.warnings, ...analysis.extraWarnings],
          auditSummary: {
            totalRecordsForInvestigation,
            chainVerified: auditVerification.valid,
          },
        });

        this.reports.set(investigationId, report);
        this.summaries.set(investigationId, {
          investigationId,
          evidenceOrigin: report.evidenceOrigin,
          isFixture: report.isFixture,
          ...(report.fixtureLabel ? { fixtureLabel: report.fixtureLabel } : {}),
          workflowName: report.workflowSummary.name,
          conclusion: report.workflowSummary.conclusion,
          status: 'completed',
          generatedAt: report.generatedAt,
          failedJobCount: report.workflowSummary.failedJobCount,
          hypothesisCount: report.hypotheses.length,
          injectionFindingCount: report.injectionFindings.length,
          insufficientEvidence: report.insufficientEvidence,
          repoFullName: `${report.identity.owner}/${report.identity.repo}`,
          runId: report.identity.runId,
          attempt: report.identity.attempt,
        });

        // Stage human-approval proposals (read-only dry-run only; never executes GitHub writes).
        this.security.approvalGate.stageProposalsForReport(report);
        await this.security.audit.flush();

        this.emitProgress(
          investigationId,
          'completed',
          `Investigation completed (${report.hypotheses.length} hypothesis/hypotheses, ${report.injectionFindings.length} security alert(s)).`,
          true,
        );

        return report;
      } catch (err) {
        const isCancelled = err instanceof KillSwitchActiveError;
        const message = err instanceof Error ? err.message : String(err);

        const prev = this.summaries.get(investigationId);
        if (prev) {
          this.summaries.set(investigationId, {
            ...prev,
            status: isCancelled ? 'cancelled' : 'failed',
          });
        }

        this.security.audit.append({
          eventType: 'system',
          investigationId,
          action: 'investigation.failed',
          permissionDecision: 'not_applicable',
          outcome: isCancelled ? 'blocked' : 'error',
          details: {
            errorName: err instanceof Error ? err.name : 'UnknownError',
            message,
          },
        });

        this.emitProgress(
          investigationId,
          isCancelled ? 'cancelled' : 'failed',
          message,
          true,
          message,
        );

        throw err;
      } finally {
        this.security.killSwitch.releaseOperation(investigationId);
      }
    });

    const report = (await dedup.promise) as InvestigationReport;
    if (dedup.deduplicated) {
      this.emitProgress(
        dedup.investigationId,
        'completed',
        'Returned deduplicated investigation report.',
        true,
      );
    }
    return {
      investigationId: dedup.investigationId,
      deduplicated: dedup.deduplicated,
      report,
    };
  }
}
