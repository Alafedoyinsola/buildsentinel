import type {
  CollectedRunEvidence,
  CollectorWarning,
  ErrorCategory,
  ErrorGroup,
  EvidenceItem,
  RankedHypothesis,
  RemediationStep,
} from '../../shared/investigation.js';

export interface DeterministicAnalysisResult {
  readonly analysisEngine: 'deterministic-rules-v1';
  readonly verifiedEvidence: readonly EvidenceItem[];
  readonly errorGroups: readonly ErrorGroup[];
  readonly hypotheses: readonly RankedHypothesis[];
  readonly insufficientEvidence: boolean;
  readonly insufficientEvidenceReason: string | null;
  readonly extraWarnings: readonly CollectorWarning[];
}

/**
 * Extension point for an optional future LLM provider.
 * Not required or used by the deterministic engine.
 */
export interface OptionalHypothesisEnricher {
  readonly name: string;
  enrich(
    evidence: CollectedRunEvidence,
    baseline: DeterministicAnalysisResult,
    signal?: AbortSignal,
  ): Promise<readonly RankedHypothesis[]>;
}

interface ErrorRule {
  readonly category: ErrorCategory;
  readonly title: string;
  readonly pattern: RegExp;
  readonly baseConfidence: number;
  readonly summaryTemplate: (sample: string, count: number) => string;
  readonly remediations: readonly RemediationStep[];
}

const ERROR_RULES: readonly ErrorRule[] = [
  {
    category: 'typescript_compile',
    title: 'TypeScript Compilation / Type Error',
    pattern: /\berror\s+TS\d{4}\b:/i,
    baseConfidence: 90,
    summaryTemplate: (sample, count) =>
      `Detected ${count} TypeScript compiler error(s), e.g. "${sample}".`,
    remediations: [
      {
        title: 'Reproduce type-check locally',
        action: 'Run the TypeScript compiler locally to inspect the exact mismatched types and fix the offending file/line.',
        riskLevel: 'safe_local',
        commandOrHint: 'npm run typecheck',
      },
      {
        title: 'Re-run workflow after pushing fix',
        action: 'Push the verified type fix or request a human-approved workflow re-run.',
        riskLevel: 'requires_human_approval',
      },
    ],
  },
  {
    category: 'missing_dependency',
    title: 'Missing Module or Package Dependency',
    pattern:
      /\b(?:Cannot find module|ERR_MODULE_NOT_FOUND|ModuleNotFoundError|ENOENT:.*node_modules|npm ERR! 404)\b/i,
    baseConfidence: 88,
    summaryTemplate: (sample, count) =>
      `Detected ${count} missing module/package error(s), e.g. "${sample}".`,
    remediations: [
      {
        title: 'Verify package.json and lockfile',
        action: 'Check that the missing package is declared in package.json, committed in package-lock.json, and accessible to the CI runner.',
        riskLevel: 'safe_local',
        commandOrHint: 'npm ci',
      },
    ],
  },
  {
    category: 'test_failure',
    title: 'Automated Test Assertion Failure',
    pattern: /\b(?:AssertionError|FAIL\s+\S+\.test\.|Expected .* to equal|✖\s+.+\(\d)/i,
    baseConfidence: 85,
    summaryTemplate: (sample, count) =>
      `Detected ${count} test failure signal(s), e.g. "${sample}".`,
    remediations: [
      {
        title: 'Run failing test suite locally',
        action: 'Execute the failing test locally to inspect expected vs. actual behavior before modifying code or fixtures.',
        riskLevel: 'safe_local',
        commandOrHint: 'npm test',
      },
    ],
  },
  {
    category: 'auth_or_permission',
    title: 'Authentication or Permission Failure',
    pattern:
      /\b(?:EACCES|Permission denied|401 Unauthorized|403 Forbidden|Resource not accessible by integration|Bad credentials)\b/i,
    baseConfidence: 82,
    summaryTemplate: (sample, count) =>
      `Detected ${count} authentication/permission error(s), e.g. "${sample}".`,
    remediations: [
      {
        title: 'Audit workflow permissions block',
        action: 'Review the least-privilege `permissions:` block in the workflow YAML and verify required secrets/tokens are configured for this branch/PR context.',
        riskLevel: 'safe_local',
      },
    ],
  },
  {
    category: 'out_of_memory',
    title: 'Out-of-Memory (OOM) / Exit Code 137',
    pattern: /\b(?:JavaScript heap out of memory|FATAL ERROR:.*heap|exit code 137|Killed)\b/i,
    baseConfidence: 84,
    summaryTemplate: (sample, count) =>
      `Detected ${count} memory exhaustion indicator(s), e.g. "${sample}".`,
    remediations: [
      {
        title: 'Inspect memory usage or cap concurrency',
        action: 'Reduce parallel worker count or set NODE_OPTIONS=--max-old-space-size in the build step if memory growth is legitimate.',
        riskLevel: 'safe_local',
      },
    ],
  },
  {
    category: 'network_or_timeout',
    title: 'Network Error or Step Timeout',
    pattern: /\b(?:ETIMEDOUT|ECONNREFUSED|ECONNRESET|ENOTFOUND|socket hang up|timed out)\b/i,
    baseConfidence: 76,
    summaryTemplate: (sample, count) =>
      `Detected ${count} network or timeout error(s), e.g. "${sample}".`,
    remediations: [
      {
        title: 'Check upstream service status and retry policy',
        action: 'Confirm whether the external endpoint was transiently unavailable before approving a workflow re-run.',
        riskLevel: 'requires_human_approval',
      },
    ],
  },
  {
    category: 'config_or_syntax',
    title: 'Syntax or Configuration Error',
    pattern: /\b(?:SyntaxError|Unexpected token|YAML.*error|Invalid configuration)\b/i,
    baseConfidence: 80,
    summaryTemplate: (sample, count) =>
      `Detected ${count} syntax or configuration error(s), e.g. "${sample}".`,
    remediations: [
      {
        title: 'Validate syntax and config files locally',
        action: 'Lint or parse the modified source/config files locally to locate the syntax issue.',
        riskLevel: 'safe_local',
      },
    ],
  },
  {
    category: 'exit_code_failure',
    title: 'Non-Zero Process Exit Code',
    pattern: /\b(?:Process completed with exit code [1-9]\d*|exited with (?:status |code )?[1-9]\d*)\b/i,
    baseConfidence: 52,
    summaryTemplate: (sample, count) =>
      `Observed ${count} non-zero exit signal(s), e.g. "${sample}", without a more specific compiler/runtime signature.`,
    remediations: [
      {
        title: 'Inspect full step log prior to exit code',
        action: 'Review the preceding lines of the failing step log on GitHub to identify the underlying command failure.',
        riskLevel: 'safe_local',
      },
    ],
  },
];

function stripTimestampPrefix(line: string): string {
  return line
    .replace(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z\s+/, '')
    .replace(/^##\[(?:error|warning|group)\]/i, '')
    .trim();
}

function looksBinaryOrCorrupt(content: string): boolean {
  if (!content.trim()) {
    return true;
  }
  let controlCount = 0;
  for (let i = 0; i < content.length; i += 1) {
    const code = content.charCodeAt(i);
    if (code < 9 || (code > 13 && code < 32)) {
      controlCount += 1;
    }
  }
  return controlCount / content.length > 0.05;
}

function scoreToConfidence(score: number): 'high' | 'medium' | 'low' {
  if (score >= 80) {
    return 'high';
  }
  if (score >= 55) {
    return 'medium';
  }
  return 'low';
}

/**
 * Deterministic rule-based GitHub Actions incident investigator.
 * Clearly separates verified observations from inferred hypotheses and
 * never masquerades as an LLM.
 */
export class DeterministicInvestigator {
  public analyze(evidence: CollectedRunEvidence): DeterministicAnalysisResult {
    const verifiedEvidence: EvidenceItem[] = [];
    const extraWarnings: CollectorWarning[] = [];
    let evidenceSeq = 1;

    const addEvidence = (item: Omit<EvidenceItem, 'id'>): string => {
      const id = `ev-${evidenceSeq}`;
      evidenceSeq += 1;
      verifiedEvidence.push({ id, ...item });
      return id;
    };

    const runRef =
      evidence.run.htmlUrl ??
      `${evidence.origin}://${evidence.identity.owner}/${evidence.identity.repo}/runs/${evidence.identity.runId}`;

    // 1. Record verified workflow run metadata
    addEvidence({
      source: 'workflow_run',
      summary: `Workflow "${evidence.run.name}" finished with status=${evidence.run.status}, conclusion=${evidence.run.conclusion ?? 'none'} (attempt ${evidence.run.attempt}).`,
      observedAt: evidence.run.updatedAt ?? evidence.collectedAt,
      reference: runRef,
    });

    // 2. Record verified commit context if present
    if (evidence.commit) {
      addEvidence({
        source: 'commit',
        summary: `Commit ${evidence.commit.sha.slice(0, 7)} by ${evidence.commit.authorName ?? 'unknown'}: "${evidence.commit.message.split(/\r?\n/)[0]?.slice(0, 120) ?? ''}"`,
        observedAt: evidence.collectedAt,
        reference: evidence.commit.htmlUrl ?? `commit://${evidence.commit.sha}`,
      });
    }

    // 3. Identify failed jobs and failed steps
    const failedJobs = evidence.jobs.filter(
      (j) => j.conclusion === 'failure' || j.conclusion === 'timed_out',
    );
    const failedStepByJob = new Map<number, string>();

    for (const job of failedJobs) {
      const jobRef = job.htmlUrl ?? `${runRef}#job-${job.id}`;
      const failedSteps = job.steps.filter(
        (s) => s.conclusion === 'failure' || s.conclusion === 'timed_out',
      );
      const primaryFailedStep = failedSteps[0];
      if (primaryFailedStep) {
        failedStepByJob.set(job.id, primaryFailedStep.name);
      }

      addEvidence({
        source: 'job',
        summary: primaryFailedStep
          ? `Job "${job.name}" (#${job.id}) failed at step ${primaryFailedStep.number} ("${primaryFailedStep.name}").`
          : `Job "${job.name}" (#${job.id}) ended with conclusion=${job.conclusion ?? 'unknown'}.`,
        observedAt: job.completedAt ?? evidence.collectedAt,
        reference: jobRef,
        jobId: job.id,
        stepName: primaryFailedStep?.name,
      });
    }

    // 4. Extract & group error signals from logs
    const groupMap = new Map<
      ErrorCategory,
      {
        rule: ErrorRule;
        evidenceIds: string[];
        sampleMessages: string[];
        exitCodes: Set<number>;
      }
    >();

    for (const log of evidence.logs) {
      if (looksBinaryOrCorrupt(log.content)) {
        extraWarnings.push({
          code: 'malformed_log',
          message: `Job "${log.jobName}" (#${log.jobId}) log excerpt appears empty or binary/corrupt and could not be reliably parsed.`,
          recoverable: true,
          sourceRef: log.sourceRef,
        });
        continue;
      }

      const lines = log.content.split(/\r?\n/);
      const stepName = failedStepByJob.get(log.jobId);

      for (let i = 0; i < lines.length; i += 1) {
        const rawLine = lines[i] ?? '';
        const cleanLine = stripTimestampPrefix(rawLine);
        if (!cleanLine) {
          continue;
        }

        for (const rule of ERROR_RULES) {
          if (!rule.pattern.test(cleanLine)) {
            continue;
          }

          const lineNumber = log.lineStart + i;
          const exitCodeMatch = /exit code (\d+)/i.exec(cleanLine);
          const exitCode = exitCodeMatch ? Number(exitCodeMatch[1]) : undefined;

          const evId = addEvidence({
            source: 'step_log',
            summary: `[${rule.title}] ${cleanLine.slice(0, 180)}`,
            observedAt: evidence.collectedAt,
            reference: `${log.sourceRef}#L${lineNumber}`,
            jobId: log.jobId,
            stepName,
            exitCode,
            excerpt: cleanLine.slice(0, 240),
          });

          let entry = groupMap.get(rule.category);
          if (!entry) {
            entry = {
              rule,
              evidenceIds: [],
              sampleMessages: [],
              exitCodes: new Set<number>(),
            };
            groupMap.set(rule.category, entry);
          }
          entry.evidenceIds.push(evId);
          if (entry.sampleMessages.length < 3 && !entry.sampleMessages.includes(cleanLine)) {
            entry.sampleMessages.push(cleanLine.slice(0, 180));
          }
          for (const code of log.exitCodes) {
            entry.exitCodes.add(code);
          }
          if (exitCode !== undefined) {
            entry.exitCodes.add(exitCode);
          }

          // Match the highest-priority rule per log line to avoid double-counting.
          break;
        }
      }
    }

    // 5. Build ErrorGroups and RankedHypotheses
    const errorGroups: ErrorGroup[] = [];
    const rawHypotheses: Array<Omit<RankedHypothesis, 'rank'>> = [];

    for (const [category, entry] of groupMap.entries()) {
      const groupId = `grp-${category}`;
      errorGroups.push({
        id: groupId,
        category,
        title: entry.rule.title,
        count: entry.evidenceIds.length,
        evidenceIds: entry.evidenceIds,
        sampleMessages: entry.sampleMessages,
        exitCodes: Array.from(entry.exitCodes),
      });

      // Boost confidence slightly when multiple corroborating lines exist, capped at 95.
      const corroboratedBoost = Math.min(5, (entry.evidenceIds.length - 1) * 2);
      const score = Math.min(95, entry.rule.baseConfidence + corroboratedBoost);
      const confidence = scoreToConfidence(score);
      const primarySample = entry.sampleMessages[0] ?? entry.rule.title;

      rawHypotheses.push({
        id: `hyp-${category}`,
        category,
        title: entry.rule.title,
        summary: entry.rule.summaryTemplate(primarySample, entry.evidenceIds.length),
        confidence,
        confidenceScore: score,
        confidenceRationale: `Matched deterministic ${category} rule across ${entry.evidenceIds.length} verified log line(s)${entry.exitCodes.size > 0 ? ` with exit code(s) ${Array.from(entry.exitCodes).join(', ')}` : ''}.`,
        supportingEvidenceIds: entry.evidenceIds,
        remediationSteps: [...entry.rule.remediations],
      });
    }

    // Rank hypotheses: specific categories above generic exit_code_failure, then by confidenceScore desc.
    rawHypotheses.sort((a, b) => {
      if (a.category === 'exit_code_failure' && b.category !== 'exit_code_failure') return 1;
      if (b.category === 'exit_code_failure' && a.category !== 'exit_code_failure') return -1;
      return b.confidenceScore - a.confidenceScore || b.supportingEvidenceIds.length - a.supportingEvidenceIds.length;
    });

    const hypotheses: RankedHypothesis[] = rawHypotheses.map((hyp, index) => ({
      rank: index + 1,
      ...hyp,
    }));

    // 6. Explicitly determine whether evidence is sufficient
    const runSucceeded = evidence.run.conclusion === 'success' && failedJobs.length === 0;
    let insufficientEvidence = false;
    let insufficientEvidenceReason: string | null = null;

    if (runSucceeded) {
      insufficientEvidence = false;
      insufficientEvidenceReason = null;
    } else if (hypotheses.length === 0) {
      insufficientEvidence = true;
      if (evidence.logs.length === 0) {
        insufficientEvidenceReason =
          'No readable job logs were collected (logs may be missing, expired, or inaccessible). Unable to determine a root cause without log evidence.';
      } else {
        insufficientEvidenceReason =
          'Collected logs contained no recognizable error signatures (or were malformed/binary). Manual log inspection is required.';
      }
    } else if (
      hypotheses.length === 1 &&
      hypotheses[0]?.category === 'exit_code_failure'
    ) {
      insufficientEvidence = true;
      insufficientEvidenceReason =
        'Only a generic non-zero exit code was observed without a specific error message in the log excerpt. Additional log context is needed for a confident diagnosis.';
    }

    return {
      analysisEngine: 'deterministic-rules-v1',
      verifiedEvidence,
      errorGroups,
      hypotheses,
      insufficientEvidence,
      insufficientEvidenceReason,
      extraWarnings,
    };
  }
}
