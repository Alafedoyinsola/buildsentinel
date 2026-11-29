import type {
  CollectedCommitContext,
  CollectedJob,
  CollectedLogExcerpt,
  CollectedRunEvidence,
  CollectorWarning,
} from '../../shared/investigation.js';
import type { InvestigationIdentity } from '../../shared/security.js';
import type { ToolPermissionRegistry } from '../security/toolRegistry.js';
import { getGhCliToken, type TokenProvider } from './auth.js';
import { resolveWorkflowRunTarget, type WorkflowRunTargetInput } from './targetParser.js';

const GITHUB_API_ORIGIN = 'https://api.github.com';

const ALLOWED_READ_PATH_PATTERNS: readonly RegExp[] = [
  /^\/repos\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\/actions\/runs\/\d+(?:\/attempts\/\d+)?$/,
  /^\/repos\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\/actions\/runs\/\d+(?:\/attempts\/\d+)?\/jobs(?:\?per_page=\d+)?$/,
  /^\/repos\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\/actions\/jobs\/\d+\/logs$/,
  /^\/repos\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\/commits\/[A-Fa-f0-9]{7,40}$/,
];

export interface GitHubCollectorOptions {
  readonly toolRegistry: ToolPermissionRegistry;
  readonly tokenProvider?: TokenProvider;
  readonly fetchImpl?: typeof fetch;
  readonly timeoutMs?: number;
  readonly maxRetries?: number;
  readonly retryBaseDelayMs?: number;
  readonly maxLogBytes?: number;
  readonly maxExcerptLines?: number;
  readonly maxFailedJobsToFetchLogs?: number;
}

export class GitHubCollectorError extends Error {
  public readonly code:
    | 'inaccessible_repo'
    | 'expired_run'
    | 'rate_limited'
    | 'network_timeout'
    | 'invalid_endpoint'
    | 'upstream_error';
  public readonly statusCode: number | undefined;

  public constructor(
    code: GitHubCollectorError['code'],
    message: string,
    statusCode?: number,
  ) {
    super(message);
    this.name = 'GitHubCollectorError';
    this.code = code;
    this.statusCode = statusCode;
  }
}

interface RawGitHubRun {
  id: number;
  run_attempt?: number;
  name?: string;
  path?: string;
  event?: string;
  status?: string;
  conclusion?: string | null;
  html_url?: string;
  head_branch?: string | null;
  head_sha?: string | null;
  created_at?: string | null;
  updated_at?: string | null;
}

interface RawGitHubJob {
  id: number;
  name: string;
  status: string;
  conclusion: string | null;
  started_at?: string | null;
  completed_at?: string | null;
  html_url?: string | null;
  runner_name?: string | null;
  steps?: Array<{
    number: number;
    name: string;
    status: string;
    conclusion: string | null;
    started_at?: string | null;
    completed_at?: string | null;
  }>;
}

interface RawGitHubCommit {
  sha: string;
  html_url?: string | null;
  commit?: {
    message?: string;
    author?: {
      name?: string | null;
    };
  };
}

export function assertAllowedGitHubApiPath(apiPath: string): string {
  if (!ALLOWED_READ_PATH_PATTERNS.some((pattern) => pattern.test(apiPath))) {
    throw new GitHubCollectorError(
      'invalid_endpoint',
      `Blocked disallowed GitHub API endpoint: ${apiPath}`,
    );
  }
  return `${GITHUB_API_ORIGIN}${apiPath}`;
}

export function extractExitCodesFromLog(logText: string): number[] {
  const codes = new Set<number>();
  const patterns = [
    /Process completed with exit code (\d+)/gi,
    /\bexited with (?:status |code )?(\d+)/gi,
    /\bexit status (\d+)/gi,
  ];
  for (const pattern of patterns) {
    let match: RegExpExecArray | null;
    while ((match = pattern.exec(logText)) !== null) {
      const code = Number(match[1]);
      if (Number.isInteger(code)) {
        codes.add(code);
      }
    }
  }
  return Array.from(codes);
}

export function buildBoundedLogExcerpt(
  rawLog: string,
  maxLines: number,
): { content: string; lineStart: number; lineEnd: number; truncated: boolean } {
  const lines = rawLog.split(/\r?\n/);
  if (lines.length <= maxLines) {
    return {
      content: rawLog,
      lineStart: 1,
      lineEnd: Math.max(1, lines.length),
      truncated: false,
    };
  }

  // Prefer keeping lines around the last error signal, plus the tail.
  const errorIndex = lines.findLastIndex((line) =>
    /\b(error|failed|exception|fatal|ts\d{4}|enoent|econnrefused|exit code [1-9])/i.test(line),
  );

  if (errorIndex >= 0) {
    const startIdx = Math.max(0, errorIndex - Math.floor(maxLines * 0.6));
    const endIdx = Math.min(lines.length, startIdx + maxLines);
    return {
      content: lines.slice(startIdx, endIdx).join('\n'),
      lineStart: startIdx + 1,
      lineEnd: endIdx,
      truncated: true,
    };
  }

  const startIdx = Math.max(0, lines.length - maxLines);
  return {
    content: lines.slice(startIdx).join('\n'),
    lineStart: startIdx + 1,
    lineEnd: lines.length,
    truncated: true,
  };
}

function isAbortError(err: unknown): boolean {
  return (
    err instanceof Error &&
    (err.name === 'AbortError' || err.name === 'TimeoutError' || err.name === 'KillSwitchActiveError')
  );
}

async function parseJsonSafe<T>(response: Response, resourceLabel: string): Promise<T> {
  try {
    return (await response.json()) as T;
  } catch {
    throw new GitHubCollectorError(
      'upstream_error',
      `Received malformed JSON from GitHub API while fetching ${resourceLabel}.`,
      response.status,
    );
  }
}

async function readBoundedText(
  response: Response,
  maxBytes: number,
): Promise<{ text: string; totalBytes: number; truncated: boolean }> {
  if (!response.body) {
    const text = await response.text();
    const byteLen = Buffer.byteLength(text, 'utf8');
    if (byteLen > maxBytes) {
      return {
        text: Buffer.from(text, 'utf8').subarray(0, maxBytes).toString('utf8'),
        totalBytes: byteLen,
        truncated: true,
      };
    }
    return { text, totalBytes: byteLen, truncated: false };
  }

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let collectedBytes = 0;
  let truncated = false;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      if (!value) {
        continue;
      }
      if (collectedBytes + value.byteLength > maxBytes) {
        const remaining = maxBytes - collectedBytes;
        if (remaining > 0) {
          chunks.push(value.subarray(0, remaining));
          collectedBytes += remaining;
        }
        truncated = true;
        await reader.cancel();
        break;
      }
      chunks.push(value);
      collectedBytes += value.byteLength;
    }
  } finally {
    reader.releaseLock();
  }

  return {
    text: Buffer.concat(chunks).toString('utf8'),
    totalBytes: collectedBytes,
    truncated,
  };
}

export class GitHubEvidenceCollector {
  private readonly toolRegistry: ToolPermissionRegistry;
  private readonly tokenProvider: TokenProvider;
  private readonly fetchImpl: typeof fetch;
  private readonly timeoutMs: number;
  private readonly maxRetries: number;
  private readonly retryBaseDelayMs: number;
  private readonly maxLogBytes: number;
  private readonly maxExcerptLines: number;
  private readonly maxFailedJobsToFetchLogs: number;

  public constructor(options: GitHubCollectorOptions) {
    this.toolRegistry = options.toolRegistry;
    this.tokenProvider = options.tokenProvider ?? getGhCliToken;
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.timeoutMs = options.timeoutMs ?? 10_000;
    this.maxRetries = options.maxRetries ?? 2;
    this.retryBaseDelayMs = options.retryBaseDelayMs ?? 150;
    this.maxLogBytes = options.maxLogBytes ?? 512 * 1024;
    this.maxExcerptLines = options.maxExcerptLines ?? 180;
    this.maxFailedJobsToFetchLogs = options.maxFailedJobsToFetchLogs ?? 5;
  }

  private async sleep(ms: number, signal?: AbortSignal): Promise<void> {
    if (signal?.aborted) {
      throw signal.reason ?? new DOMException('Aborted', 'AbortError');
    }
    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => {
        signal?.removeEventListener('abort', onAbort);
        resolve();
      }, ms);
      const onAbort = () => {
        clearTimeout(timer);
        reject(signal?.reason ?? new DOMException('Aborted', 'AbortError'));
      };
      signal?.addEventListener('abort', onAbort, { once: true });
    });
  }

  private async fetchAllowedEndpoint(
    apiPath: string,
    token: string,
    accept: string,
    signal?: AbortSignal,
  ): Promise<Response> {
    const url = assertAllowedGitHubApiPath(apiPath);

    let lastError: unknown;
    for (let attempt = 0; attempt <= this.maxRetries; attempt += 1) {
      if (signal?.aborted) {
        throw signal.reason ?? new DOMException('Aborted', 'AbortError');
      }

      const timeoutController = new AbortController();
      const timeoutId = setTimeout(
        () => timeoutController.abort(new GitHubCollectorError('network_timeout', `GitHub API request timed out after ${this.timeoutMs}ms.`)),
        this.timeoutMs,
      );

      const combinedSignal = signal
        ? AbortSignal.any([signal, timeoutController.signal])
        : timeoutController.signal;

      try {
        const response = await this.fetchImpl(url, {
          method: 'GET',
          headers: {
            Accept: accept,
            Authorization: `Bearer ${token}`,
            'User-Agent': 'BuildSentinel/0.1.0 (read-only)',
            'X-GitHub-Api-Version': '2022-11-28',
          },
          redirect: 'follow',
          signal: combinedSignal,
        });

        clearTimeout(timeoutId);

        // Retry only on transient 5xx responses.
        if (response.status >= 500 && attempt < this.maxRetries) {
          await this.sleep(this.retryBaseDelayMs * 2 ** attempt, signal);
          continue;
        }

        return response;
      } catch (err) {
        clearTimeout(timeoutId);
        if (signal?.aborted) {
          throw signal.reason ?? err;
        }
        if (timeoutController.signal.aborted) {
          lastError = timeoutController.signal.reason;
        } else {
          lastError = err;
        }

        if (attempt < this.maxRetries) {
          await this.sleep(this.retryBaseDelayMs * 2 ** attempt, signal);
          continue;
        }

        if (lastError instanceof GitHubCollectorError) {
          throw lastError;
        }
        if (isAbortError(lastError)) {
          throw new GitHubCollectorError(
            'network_timeout',
            `GitHub API request timed out after ${this.timeoutMs}ms.`,
          );
        }
        throw new GitHubCollectorError(
          'upstream_error',
          `Network error while contacting GitHub API: ${lastError instanceof Error ? lastError.message : 'unknown error'}`,
        );
      }
    }

    throw new GitHubCollectorError('upstream_error', 'Exhausted bounded retries for GitHub API.');
  }

  private classifyHttpFailure(response: Response, resourceLabel: string): GitHubCollectorError {
    const remaining = response.headers.get('x-ratelimit-remaining');
    const resetHeader = response.headers.get('x-ratelimit-reset');
    if (response.status === 429 || (response.status === 403 && remaining === '0')) {
      const resetHint = resetHeader ? ` (resets at epoch ${resetHeader})` : '';
      return new GitHubCollectorError(
        'rate_limited',
        `GitHub API rate limit exceeded while fetching ${resourceLabel}${resetHint}.`,
        response.status,
      );
    }
    if (response.status === 410) {
      return new GitHubCollectorError(
        'expired_run',
        `${resourceLabel} has expired or is no longer retained by GitHub (HTTP 410).`,
        410,
      );
    }
    if (response.status === 401 || response.status === 403 || response.status === 404) {
      return new GitHubCollectorError(
        'inaccessible_repo',
        `Unable to access ${resourceLabel} (HTTP ${response.status}). Verify repository visibility and token scopes.`,
        response.status,
      );
    }
    return new GitHubCollectorError(
      'upstream_error',
      `GitHub API returned HTTP ${response.status} while fetching ${resourceLabel}.`,
      response.status,
    );
  }

  public async collect(
    targetInput: WorkflowRunTargetInput,
    options?: { readonly investigationId?: string; readonly signal?: AbortSignal },
  ): Promise<CollectedRunEvidence> {
    const identity: InvestigationIdentity = resolveWorkflowRunTarget(targetInput);
    const investigationId =
      options?.investigationId ??
      `${identity.owner.toLowerCase()}/${identity.repo.toLowerCase()}#${identity.runId}@${identity.attempt}`;
    const signal = options?.signal;
    const warnings: CollectorWarning[] = [];

    // Retrieve token in-memory only; never log or return it.
    const token = await this.tokenProvider();

    // 1. Fetch workflow run metadata
    const runPath =
      identity.attempt > 1
        ? `/repos/${identity.owner}/${identity.repo}/actions/runs/${identity.runId}/attempts/${identity.attempt}`
        : `/repos/${identity.owner}/${identity.repo}/actions/runs/${identity.runId}`;

    const rawRun = await this.toolRegistry.executeAuthorized(
      'github.get_workflow_run',
      { investigationId },
      async () => {
        const res = await this.fetchAllowedEndpoint(
          runPath,
          token,
          'application/vnd.github+json',
          signal,
        );
        if (!res.ok) {
          throw this.classifyHttpFailure(res, `workflow run #${identity.runId}`);
        }
        return await parseJsonSafe<RawGitHubRun>(res, `workflow run #${identity.runId}`);
      },
    );

    // 2. Fetch workflow jobs
    const jobsPath =
      identity.attempt > 1
        ? `/repos/${identity.owner}/${identity.repo}/actions/runs/${identity.runId}/attempts/${identity.attempt}/jobs?per_page=100`
        : `/repos/${identity.owner}/${identity.repo}/actions/runs/${identity.runId}/jobs?per_page=100`;

    const rawJobs = await this.toolRegistry.executeAuthorized(
      'github.list_workflow_jobs',
      { investigationId },
      async () => {
        const res = await this.fetchAllowedEndpoint(
          jobsPath,
          token,
          'application/vnd.github+json',
          signal,
        );
        if (!res.ok) {
          throw this.classifyHttpFailure(res, `jobs for run #${identity.runId}`);
        }
        const data = await parseJsonSafe<{ jobs?: RawGitHubJob[] }>(
          res,
          `jobs for run #${identity.runId}`,
        );
        return data.jobs ?? [];
      },
    );

    const jobs: CollectedJob[] = rawJobs.map((job) => ({
      id: job.id,
      name: job.name,
      status: job.status,
      conclusion: job.conclusion,
      startedAt: job.started_at ?? null,
      completedAt: job.completed_at ?? null,
      htmlUrl: job.html_url ?? null,
      runnerName: job.runner_name ?? null,
      steps: (job.steps ?? []).map((step) => ({
        number: step.number,
        name: step.name,
        status: step.status,
        conclusion: step.conclusion,
        startedAt: step.started_at ?? null,
        completedAt: step.completed_at ?? null,
      })),
    }));

    // 3. Fetch bounded logs for failed jobs (or timed_out / cancelled jobs if none explicitly failed)
    const targetJobs = jobs
      .filter((j) => j.conclusion === 'failure' || j.conclusion === 'timed_out')
      .slice(0, this.maxFailedJobsToFetchLogs);

    const logs: CollectedLogExcerpt[] = [];
    for (const job of targetJobs) {
      if (signal?.aborted) {
        throw signal.reason ?? new DOMException('Aborted', 'AbortError');
      }

      const logPath = `/repos/${identity.owner}/${identity.repo}/actions/jobs/${job.id}/logs`;
      const sourceRef =
        job.htmlUrl ??
        `https://github.com/${identity.owner}/${identity.repo}/actions/runs/${identity.runId}/job/${job.id}`;

      try {
        const logResult = await this.toolRegistry.executeAuthorized(
          'github.get_job_logs',
          { investigationId },
          async () => {
            const res = await this.fetchAllowedEndpoint(
              logPath,
              token,
              'application/vnd.github+json',
              signal,
            );
            if (res.status === 410) {
              warnings.push({
                code: 'expired_run',
                message: `Logs for job "${job.name}" (#${job.id}) have expired on GitHub (HTTP 410).`,
                recoverable: true,
                sourceRef,
              });
              return null;
            }
            if (res.status === 404) {
              warnings.push({
                code: 'missing_logs',
                message: `Logs for job "${job.name}" (#${job.id}) are unavailable (HTTP 404).`,
                recoverable: true,
                sourceRef,
              });
              return null;
            }
            if (!res.ok) {
              const err = this.classifyHttpFailure(res, `logs for job #${job.id}`);
              warnings.push({
                code:
                  err.code === 'rate_limited'
                    ? 'rate_limited'
                    : err.code === 'inaccessible_repo'
                      ? 'inaccessible_repo'
                      : 'missing_logs',
                message: err.message,
                recoverable: true,
                sourceRef,
              });
              return null;
            }
            return await readBoundedText(res, this.maxLogBytes);
          },
        );

        if (logResult) {
          const excerpt = buildBoundedLogExcerpt(logResult.text, this.maxExcerptLines);
          const truncated = logResult.truncated || excerpt.truncated;
          if (truncated) {
            warnings.push({
              code: 'truncated_logs',
              message: `Logs for job "${job.name}" (#${job.id}) were bounded to ${excerpt.lineEnd - excerpt.lineStart + 1} lines (max ${this.maxLogBytes} bytes).`,
              recoverable: true,
              sourceRef,
            });
          }
          logs.push({
            jobId: job.id,
            jobName: job.name,
            sourceRef,
            lineStart: excerpt.lineStart,
            lineEnd: excerpt.lineEnd,
            truncated,
            totalBytes: logResult.totalBytes,
            content: excerpt.content,
            exitCodes: extractExitCodesFromLog(logResult.text),
          });
        }
      } catch (err) {
        if (err instanceof GitHubCollectorError && err.code === 'network_timeout') {
          warnings.push({
            code: 'network_timeout',
            message: `Timed out fetching logs for job "${job.name}" (#${job.id}).`,
            recoverable: true,
            sourceRef,
          });
          continue;
        }
        throw err;
      }
    }

    // 4. Fetch commit context if head_sha is present (non-fatal if unavailable)
    let commit: CollectedCommitContext | null = null;
    if (rawRun.head_sha && /^[A-Fa-f0-9]{7,40}$/.test(rawRun.head_sha)) {
      const commitPath = `/repos/${identity.owner}/${identity.repo}/commits/${rawRun.head_sha}`;
      try {
        commit = await this.toolRegistry.executeAuthorized(
          'github.get_commit',
          { investigationId },
          async () => {
            const res = await this.fetchAllowedEndpoint(
              commitPath,
              token,
              'application/vnd.github+json',
              signal,
            );
            if (!res.ok) {
              warnings.push({
                code: 'commit_unavailable',
                message: `Commit ${rawRun.head_sha?.slice(0, 7)} metadata unavailable (HTTP ${res.status}).`,
                recoverable: true,
              });
              return null;
            }
            const rawCommit = (await res.json()) as RawGitHubCommit;
            return {
              sha: rawCommit.sha,
              message: rawCommit.commit?.message ?? '',
              authorName: rawCommit.commit?.author?.name ?? null,
              htmlUrl: rawCommit.html_url ?? null,
            };
          },
        );
      } catch (err) {
        if (err instanceof GitHubCollectorError && err.code === 'network_timeout') {
          warnings.push({
            code: 'network_timeout',
            message: `Timed out fetching commit ${rawRun.head_sha.slice(0, 7)} metadata.`,
            recoverable: true,
          });
        } else {
          throw err;
        }
      }
    }

    return {
      origin: 'live_github',
      isFixture: false,
      identity: {
        owner: identity.owner,
        repo: identity.repo,
        runId: rawRun.id ?? identity.runId,
        attempt: rawRun.run_attempt ?? identity.attempt,
      },
      collectedAt: new Date().toISOString(),
      run: {
        id: rawRun.id ?? identity.runId,
        attempt: rawRun.run_attempt ?? identity.attempt,
        name: rawRun.name ?? 'Unnamed Workflow',
        workflowPath: rawRun.path ?? null,
        event: rawRun.event ?? 'unknown',
        status: rawRun.status ?? 'unknown',
        conclusion: rawRun.conclusion ?? null,
        htmlUrl:
          rawRun.html_url ??
          `https://github.com/${identity.owner}/${identity.repo}/actions/runs/${identity.runId}`,
        headBranch: rawRun.head_branch ?? null,
        headSha: rawRun.head_sha ?? null,
        createdAt: rawRun.created_at ?? null,
        updatedAt: rawRun.updated_at ?? null,
      },
      commit,
      jobs,
      logs,
      warnings,
    };
  }
}
