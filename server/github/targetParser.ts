import {
  InvestigationIdentitySchema,
  type InvestigationIdentity,
} from '../../shared/security.js';

export type WorkflowRunTargetInput =
  | string
  | {
      readonly runUrl?: string;
      readonly owner?: string;
      readonly repo?: string;
      readonly runId?: number | string;
      readonly attempt?: number | string;
    };

const GITHUB_RUN_PATH_PATTERN =
  /^\/([A-Za-z0-9_.-]{1,100})\/([A-Za-z0-9_.-]{1,100})\/actions\/runs\/(\d+)(?:\/attempts\/(\d+))?(?:\/job\/\d+)?\/?$/;

export function parseWorkflowRunUrl(rawUrl: string): InvestigationIdentity {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error('Invalid GitHub workflow run URL.');
  }

  if (parsed.protocol !== 'https:' || parsed.hostname.toLowerCase() !== 'github.com') {
    throw new Error(
      'Only standard https://github.com/{owner}/{repo}/actions/runs/{runId} URLs are accepted.',
    );
  }

  const match = GITHUB_RUN_PATH_PATTERN.exec(parsed.pathname);
  if (!match) {
    throw new Error(
      'URL must match https://github.com/{owner}/{repo}/actions/runs/{runId} (optional /attempts/{attempt}).',
    );
  }

  const [, owner, repo, runIdStr, attemptStr] = match;
  return InvestigationIdentitySchema.parse({
    owner,
    repo,
    runId: Number(runIdStr),
    attempt: attemptStr ? Number(attemptStr) : 1,
  });
}

export function resolveWorkflowRunTarget(input: WorkflowRunTargetInput): InvestigationIdentity {
  if (typeof input === 'string') {
    return parseWorkflowRunUrl(input);
  }

  if (input && typeof input === 'object') {
    if (typeof input.runUrl === 'string' && input.runUrl.trim().length > 0) {
      return parseWorkflowRunUrl(input.runUrl);
    }

    return InvestigationIdentitySchema.parse({
      owner: input.owner,
      repo: input.repo,
      runId: typeof input.runId === 'string' ? Number(input.runId) : input.runId,
      attempt:
        input.attempt === undefined
          ? 1
          : typeof input.attempt === 'string'
            ? Number(input.attempt)
            : input.attempt,
    });
  }

  throw new Error('A valid GitHub workflow run URL or { owner, repo, runId } object is required.');
}
