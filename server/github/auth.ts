import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

export type TokenProvider = () => Promise<string>;

export class GitHubAuthError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = 'GitHubAuthError';
  }
}

/**
 * Retrieves an in-memory GitHub token from the existing authenticated `gh` CLI session.
 * Falls back to the optional server-side-only `GITHUB_READONLY_TOKEN` environment variable
 * when running on a cloud host where `gh` CLI is not installed.
 * Never spawns a shell, never logs or exposes the token value, and keeps credentials in memory only.
 */
export async function getGhCliToken(env: NodeJS.ProcessEnv = process.env): Promise<string> {
  try {
    const { stdout } = await execFileAsync('gh', ['auth', 'token'], {
      timeout: 5000,
      windowsHide: true,
      maxBuffer: 16 * 1024,
    });
    const token = stdout.trim();
    if (token) {
      return token;
    }
  } catch {
    // Fall through to optional server-side read-only token fallback if configured.
  }

  const envToken = env['GITHUB_READONLY_TOKEN']?.trim();
  if (envToken) {
    return envToken;
  }

  throw new GitHubAuthError(
    'Unable to obtain GitHub credentials from authenticated `gh` CLI session or optional server-side GITHUB_READONLY_TOKEN.',
  );
}

export interface GhCliConnectionStatus {
  readonly cliInstalled: boolean;
  readonly authenticated: boolean;
  readonly account: string | null;
  readonly mode: 'read-only';
}

/**
 * Checks whether the GitHub CLI (or optional server-side read-only token) is
 * authenticated without ever requesting or exposing token values.
 */
export async function getGhCliStatus(
  env: NodeJS.ProcessEnv = process.env,
): Promise<GhCliConnectionStatus> {
  try {
    const { stdout, stderr } = await execFileAsync('gh', ['auth', 'status'], {
      timeout: 5000,
      windowsHide: true,
      maxBuffer: 32 * 1024,
    });
    const combined = `${stdout}\n${stderr}`;
    const accountMatch = /Logged in to github\.com account\s+([A-Za-z0-9_-]+)/i.exec(combined);
    if (accountMatch || /Logged in to github\.com/i.test(combined)) {
      return {
        cliInstalled: true,
        authenticated: true,
        account: accountMatch?.[1] ?? null,
        mode: 'read-only',
      };
    }
  } catch (err) {
    const isMissingBinary =
      err instanceof Error && 'code' in err && (err as NodeJS.ErrnoException).code === 'ENOENT';
    const hasEnvToken = Boolean(env['GITHUB_READONLY_TOKEN']?.trim());
    return {
      cliInstalled: !isMissingBinary,
      authenticated: hasEnvToken,
      account: hasEnvToken ? 'read-only-pat (server env)' : null,
      mode: 'read-only',
    };
  }

  const hasEnvToken = Boolean(env['GITHUB_READONLY_TOKEN']?.trim());
  return {
    cliInstalled: true,
    authenticated: hasEnvToken,
    account: hasEnvToken ? 'read-only-pat (server env)' : null,
    mode: 'read-only',
  };
}
