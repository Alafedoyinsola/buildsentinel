import fs from 'node:fs';
import { Router, type Request, type Response } from 'express';
import { z } from 'zod';
import { ApprovalStatusSchema, type ControlRoomStatus } from '../../shared/approval.js';
import { AuditEventTypeSchema } from '../../shared/security.js';
import type { AppConfig } from '../config.js';
import type { InvestigationLifecycle } from '../engine/lifecycle.js';
import { listLocalFixtures } from '../fixtures/loader.js';
import { getGhCliStatus, GitHubAuthError, type GhCliConnectionStatus } from '../github/auth.js';
import { GitHubCollectorError } from '../github/collector.js';
import {
  ApprovalNotFoundError,
  ApprovalStateError,
  AuditPersistenceError,
  KillSwitchActiveError,
  ToolAuthorizationError,
  type SecurityCore,
} from '../security/index.js';

const StartLiveInvestigationSchema = z
  .object({
    runUrl: z.string().trim().min(1).optional(),
    owner: z.string().trim().min(1).optional(),
    repo: z.string().trim().min(1).optional(),
    runId: z.coerce.number().int().positive().optional(),
    attempt: z.coerce.number().int().positive().optional(),
  })
  .refine((data) => Boolean(data.runUrl) || (Boolean(data.owner) && Boolean(data.repo) && Boolean(data.runId)), {
    message: 'Provide either runUrl or { owner, repo, runId }.',
  });

const StartFixtureInvestigationSchema = z.object({
  fixtureId: z.string().trim().min(1),
});

const CancelInvestigationSchema = z.object({
  reason: z.string().trim().min(1).max(300).default('Cancelled by operator'),
  actor: z.string().trim().min(1).max(100).default('operator'),
});

const ApproveProposalSchema = z.object({
  actor: z.string().trim().min(1).max(100),
  note: z.string().trim().max(500).optional(),
});

const RejectProposalSchema = z.object({
  actor: z.string().trim().min(1).max(100),
  reason: z.string().trim().min(1).max(500),
});

const EngageKillSwitchSchema = z.object({
  reason: z.string().trim().min(1).max(300),
  actor: z.string().trim().min(1).max(100),
});

const ResumeKillSwitchSchema = z.object({
  confirmationPhrase: z.string().min(1).max(120),
  actor: z.string().trim().min(1).max(100),
});

function sendValidationError(res: Response, error: z.ZodError): void {
  res.status(400).json({
    error: 'validation_error',
    message: error.issues[0]?.message ?? 'Invalid request payload.',
    issues: error.issues.map((i) => ({ path: i.path.join('.'), message: i.message })),
  });
}

function handleDomainError(res: Response, err: unknown): void {
  if (err instanceof AuditPersistenceError) {
    res.status(503).json({
      error: 'audit_persistence_error',
      message: err.message,
    });
    return;
  }
  if (err instanceof KillSwitchActiveError) {
    res.status(423).json({ error: 'kill_switch_active', message: err.message });
    return;
  }
  if (err instanceof ToolAuthorizationError) {
    res.status(403).json({
      error: 'tool_denied',
      message: err.message,
      decision: err.decision,
    });
    return;
  }
  if (err instanceof ApprovalNotFoundError) {
    res.status(404).json({ error: 'not_found', message: err.message });
    return;
  }
  if (err instanceof ApprovalStateError) {
    res.status(409).json({ error: 'invalid_state', message: err.message });
    return;
  }
  if (err instanceof GitHubAuthError) {
    res.status(401).json({ error: 'github_auth_error', message: err.message });
    return;
  }
  if (err instanceof GitHubCollectorError) {
    const status =
      err.code === 'rate_limited'
        ? 429
        : err.code === 'inaccessible_repo'
          ? 403
          : err.code === 'expired_run'
            ? 410
            : err.code === 'network_timeout'
              ? 504
              : 502;
    res.status(status).json({ error: err.code, message: err.message });
    return;
  }
  if (err instanceof Error) {
    res.status(400).json({ error: 'request_failed', message: err.message });
    return;
  }
  res.status(500).json({ error: 'internal_error', message: 'Unexpected server error.' });
}

export interface ApiRouterDeps {
  readonly config: AppConfig;
  readonly security: SecurityCore;
  readonly lifecycle: InvestigationLifecycle;
  readonly ghStatusProvider?: () => Promise<GhCliConnectionStatus>;
}

export function createApiRouter(deps: ApiRouterDeps): Router {
  const router = Router();
  const { config, security, lifecycle } = deps;
  const ghStatusProvider = deps.ghStatusProvider ?? getGhCliStatus;

  // Offline fixtures catalog
  router.get('/fixtures', (_req: Request, res: Response) => {
    res.json({
      isFixture: true,
      fixtures: listLocalFixtures(),
    });
  });

  // Server-Sent Events stream for live backend progress updates
  router.get('/events', (req: Request, res: Response) => {
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders?.();

    const sendEvent = (eventName: string, payload: unknown) => {
      res.write(`event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`);
    };

    sendEvent('connected', {
      timestamp: new Date().toISOString(),
      killSwitchEngaged: security.killSwitch.isGlobalEngaged(),
    });

    const onProgress = (evt: unknown) => sendEvent('progress', evt);
    lifecycle.events.on('progress', onProgress);

    const heartbeat = setInterval(() => {
      res.write(': heartbeat\n\n');
    }, 25_000);

    req.on('close', () => {
      clearInterval(heartbeat);
      lifecycle.events.off('progress', onProgress);
      res.end();
    });
  });

  // Start live GitHub investigation (read-only)
  router.post('/investigations/live', async (req: Request, res: Response) => {
    const parsed = StartLiveInvestigationSchema.safeParse(req.body);
    if (!parsed.success) {
      sendValidationError(res, parsed.error);
      return;
    }

    try {
      const result = await lifecycle.run({
        mode: 'live_github',
        target: parsed.data,
      });
      res.status(200).json(result);
    } catch (err) {
      handleDomainError(res, err);
    }
  });

  // Start offline fixture investigation
  router.post('/investigations/fixture', async (req: Request, res: Response) => {
    const parsed = StartFixtureInvestigationSchema.safeParse(req.body);
    if (!parsed.success) {
      sendValidationError(res, parsed.error);
      return;
    }

    try {
      const result = await lifecycle.run({
        mode: 'local_fixture',
        fixtureId: parsed.data.fixtureId,
      });
      res.status(200).json(result);
    } catch (err) {
      handleDomainError(res, err);
    }
  });

  // List investigations
  router.get('/investigations', (_req: Request, res: Response) => {
    res.json({
      investigations: lifecycle.listInvestigations(),
      recentProgress: lifecycle.getRecentProgress(),
    });
  });

  // Retrieve full investigation report
  router.get('/investigations/:id', (req: Request, res: Response) => {
    const id = String(req.params['id'] ?? '');
    const report = lifecycle.getReport(id);
    if (!report) {
      res.status(404).json({ error: 'not_found', message: `Investigation "${id}" not found.` });
      return;
    }
    res.json({ report });
  });

  // Retrieve verified evidence and hypotheses for an investigation
  router.get('/investigations/:id/evidence', (req: Request, res: Response) => {
    const id = String(req.params['id'] ?? '');
    const report = lifecycle.getReport(id);
    if (!report) {
      res.status(404).json({ error: 'not_found', message: `Investigation "${id}" not found.` });
      return;
    }
    res.json({
      investigationId: report.investigationId,
      evidenceOrigin: report.evidenceOrigin,
      isFixture: report.isFixture,
      analysisEngine: report.analysisEngine,
      verifiedEvidence: report.verifiedEvidence,
      errorGroups: report.errorGroups,
      hypotheses: report.hypotheses,
      insufficientEvidence: report.insufficientEvidence,
      insufficientEvidenceReason: report.insufficientEvidenceReason,
    });
  });

  // Cancel an investigation
  router.post('/investigations/:id/cancel', async (req: Request, res: Response) => {
    const id = String(req.params['id'] ?? '');
    const parsed = CancelInvestigationSchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      sendValidationError(res, parsed.error);
      return;
    }
    try {
      const abortedActive = security.killSwitch.cancelInvestigation(
        id,
        parsed.data.reason,
        parsed.data.actor,
      );
      await security.audit.flush();
      res.json({
        investigationId: id,
        cancelled: true,
        abortedActiveOperation: abortedActive,
      });
    } catch (err) {
      handleDomainError(res, err);
    }
  });

  // View aggregated prompt-injection & security findings
  router.get('/security/findings', (_req: Request, res: Response) => {
    res.json({
      findings: lifecycle.listAllSecurityFindings(),
    });
  });

  // View append-only audit trace records + chain verification
  router.get('/audit', async (req: Request, res: Response) => {
    const eventTypeRaw = req.query['eventType'];
    const investigationIdRaw = req.query['investigationId'];

    try {
      let records = await security.audit.readAllAsync();
      if (typeof eventTypeRaw === 'string' && eventTypeRaw.trim()) {
        const parsedType = AuditEventTypeSchema.safeParse(eventTypeRaw.trim());
        if (!parsedType.success) {
          sendValidationError(res, parsedType.error);
          return;
        }
        records = records.filter((r) => r.eventType === parsedType.data);
      }
      if (typeof investigationIdRaw === 'string' && investigationIdRaw.trim()) {
        records = records.filter((r) => r.investigationId === investigationIdRaw.trim());
      }

      const verification = await security.audit.verifyAsync();
      res.json({
        records: [...records].reverse(),
        verification,
      });
    } catch (err) {
      handleDomainError(res, err);
    }
  });

  // Explicit audit chain verification endpoint
  router.post('/audit/verify', async (_req: Request, res: Response) => {
    try {
      const verification = await security.audit.verifyAsync();
      res.json({ verification });
    } catch (err) {
      handleDomainError(res, err);
    }
  });

  // List pending/decided remediation proposals
  router.get('/approvals', (req: Request, res: Response) => {
    const statusRaw = req.query['status'];
    if (typeof statusRaw === 'string' && statusRaw.trim()) {
      const parsed = ApprovalStatusSchema.safeParse(statusRaw.trim());
      if (!parsed.success) {
        sendValidationError(res, parsed.error);
        return;
      }
      res.json({
        writeOperationsEnabled: false,
        proposals: security.approvalGate.list(parsed.data),
      });
      return;
    }
    res.json({
      writeOperationsEnabled: false,
      proposals: security.approvalGate.list(),
    });
  });

  // Approve remediation proposal (dry-run only; never executes GitHub writes)
  router.post('/approvals/:id/approve', async (req: Request, res: Response) => {
    const id = String(req.params['id'] ?? '');
    const parsed = ApproveProposalSchema.safeParse(req.body);
    if (!parsed.success) {
      sendValidationError(res, parsed.error);
      return;
    }
    try {
      const proposal = security.approvalGate.approve(id, parsed.data.actor, parsed.data.note);
      await security.audit.flush();
      res.json({ proposal });
    } catch (err) {
      handleDomainError(res, err);
    }
  });

  // Reject remediation proposal
  router.post('/approvals/:id/reject', async (req: Request, res: Response) => {
    const id = String(req.params['id'] ?? '');
    const parsed = RejectProposalSchema.safeParse(req.body);
    if (!parsed.success) {
      sendValidationError(res, parsed.error);
      return;
    }
    try {
      const proposal = security.approvalGate.reject(id, parsed.data.actor, parsed.data.reason);
      await security.audit.flush();
      res.json({ proposal });
    } catch (err) {
      handleDomainError(res, err);
    }
  });

  // Activate global kill switch
  router.post('/kill-switch/engage', async (req: Request, res: Response) => {
    const parsed = EngageKillSwitchSchema.safeParse(req.body);
    if (!parsed.success) {
      sendValidationError(res, parsed.error);
      return;
    }
    try {
      const snapshot = security.killSwitch.engageGlobal(parsed.data.reason, parsed.data.actor);
      await security.audit.flush();
      res.json({ killSwitch: snapshot });
    } catch (err) {
      handleDomainError(res, err);
    }
  });

  // Deliberately recover from global kill switch
  router.post('/kill-switch/resume', async (req: Request, res: Response) => {
    const parsed = ResumeKillSwitchSchema.safeParse(req.body);
    if (!parsed.success) {
      sendValidationError(res, parsed.error);
      return;
    }
    try {
      const snapshot = security.killSwitch.resumeGlobal(
        parsed.data.confirmationPhrase,
        parsed.data.actor,
      );
      await security.audit.flush();
      res.json({ killSwitch: snapshot });
    } catch (err) {
      handleDomainError(res, err);
    }
  });

  // Control Room aggregated live status
  router.get('/control-room', async (_req: Request, res: Response) => {
    try {
      const [githubConnection, auditVerification] = await Promise.all([
        ghStatusProvider(),
        security.audit.verifyAsync(),
      ]);
      const monitoredRepositories = Array.from(
        new Set(lifecycle.listInvestigations().map((i) => i.repoFullName)),
      );

      const payload: ControlRoomStatus = {
        githubConnection,
        securityPosture: {
          readOnlyDefault: true,
          humanApprovalRequired: true,
          writeOperationsEnabled: config.writeOperationsEnabled,
          killSwitchEngaged: security.killSwitch.isGlobalEngaged(),
          traceDirectoryConfigured:
            config.auditStore === 'supabase' ? true : fs.existsSync(config.tracesDir),
        },
        killSwitch: security.killSwitch.getSnapshot(),
        permissions: security.toolRegistry.listTools(),
        auditVerification,
        monitoredRepositories,
      };

      res.json(payload);
    } catch (err) {
      handleDomainError(res, err);
    }
  });

  return router;
}
