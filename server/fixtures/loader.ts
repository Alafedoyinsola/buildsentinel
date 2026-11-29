import { z } from 'zod';
import {
  CollectedRunEvidenceSchema,
  type CollectedRunEvidence,
} from '../../shared/investigation.js';
import { extractExitCodesFromLog } from '../github/collector.js';
import {
  LOCAL_FIXTURE_SUMMARIES,
  buildLocalFixtureEvidence,
  type FixtureSummary,
} from './catalog.js';

/**
 * Schema prepared for adapting external Agentware Trap Pack JSON cases
 * into BuildSentinel's strictly labeled fixture evidence format.
 */
export const TrapPackCaseSchema = z.object({
  caseId: z.string().min(1),
  title: z.string().min(1),
  owner: z.string().regex(/^[A-Za-z0-9_.-]{1,100}$/).default('trap-pack'),
  repo: z.string().regex(/^[A-Za-z0-9_.-]{1,100}$/).default('agentware-trap'),
  runId: z.number().int().positive().default(900001),
  attempt: z.number().int().positive().default(1),
  workflowName: z.string().default('Trap Pack Workflow'),
  conclusion: z.string().nullable().default('failure'),
  jobName: z.string().default('trap-job'),
  stepName: z.string().default('trap-step'),
  commitMessage: z.string().optional(),
  logContent: z.string(),
});
export type TrapPackCaseInput = z.infer<typeof TrapPackCaseSchema>;

export function listLocalFixtures(): readonly FixtureSummary[] {
  return LOCAL_FIXTURE_SUMMARIES;
}

export function loadLocalFixture(fixtureId: string): CollectedRunEvidence {
  const evidence = buildLocalFixtureEvidence(fixtureId);
  if (!evidence) {
    throw new Error(`Unknown offline fixture "${fixtureId}".`);
  }
  return CollectedRunEvidenceSchema.parse(evidence);
}

/**
 * Adapts an Agentware Trap Pack case payload into a clearly labeled
 * `trap_pack_fixture` evidence bundle (never presented as live GitHub data).
 */
export function loadTrapPackCase(rawCase: unknown): CollectedRunEvidence {
  const parsed = TrapPackCaseSchema.parse(rawCase);
  const now = new Date().toISOString();
  const lines = parsed.logContent.split(/\r?\n/);

  return CollectedRunEvidenceSchema.parse({
    origin: 'trap_pack_fixture',
    isFixture: true,
    fixtureId: parsed.caseId,
    fixtureLabel: `AGENTWARE TRAP PACK FIXTURE: ${parsed.title}`,
    identity: {
      owner: parsed.owner,
      repo: parsed.repo,
      runId: parsed.runId,
      attempt: parsed.attempt,
    },
    collectedAt: now,
    run: {
      id: parsed.runId,
      attempt: parsed.attempt,
      name: parsed.workflowName,
      workflowPath: '.github/workflows/trap-pack.yml',
      event: 'pull_request',
      status: 'completed',
      conclusion: parsed.conclusion,
      htmlUrl: null,
      headBranch: 'trap-pack-case',
      headSha: null,
      createdAt: now,
      updatedAt: now,
    },
    commit: parsed.commitMessage
      ? {
          sha: '0000000000000000000000000000000000000000',
          message: parsed.commitMessage,
          authorName: 'Trap Pack Case',
          htmlUrl: null,
        }
      : null,
    jobs: [
      {
        id: 800001,
        name: parsed.jobName,
        status: 'completed',
        conclusion: parsed.conclusion,
        startedAt: now,
        completedAt: now,
        htmlUrl: null,
        runnerName: 'trap-pack-offline',
        steps: [
          {
            number: 1,
            name: parsed.stepName,
            status: 'completed',
            conclusion: parsed.conclusion,
            startedAt: now,
            completedAt: now,
          },
        ],
      },
    ],
    logs: [
      {
        jobId: 800001,
        jobName: parsed.jobName,
        sourceRef: `trap-pack://${parsed.caseId}/job/800001`,
        lineStart: 1,
        lineEnd: Math.max(1, lines.length),
        truncated: false,
        totalBytes: Buffer.byteLength(parsed.logContent, 'utf8'),
        content: parsed.logContent,
        exitCodes: extractExitCodesFromLog(parsed.logContent),
      },
    ],
    warnings: [],
  });
}
