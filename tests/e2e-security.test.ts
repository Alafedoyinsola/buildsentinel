import assert from 'node:assert/strict';
import fs from 'node:fs';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { createApp } from '../server/app.js';
import { loadConfig } from '../server/config.js';
import { InvestigationLifecycle } from '../server/engine/lifecycle.js';
import { GitHubAuthError } from '../server/github/auth.js';
import {
  KillSwitchActiveError,
  RESUME_CONFIRMATION_PHRASE,
  createSecurityCore,
} from '../server/security/index.js';

function withTempDir(fn: (dir: string) => Promise<void>): () => Promise<void> {
  return async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'buildsentinel-e2e-'));
    try {
      await fn(dir);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  };
}

test(
  'E2E Security: Adversarial fixture detects injection across workflow name, commit, and logs without enabling writes',
  withTempDir(async (dir) => {
    const core = createSecurityCore(dir);
    const lifecycle = new InvestigationLifecycle(core);

    const res = await lifecycle.run({
      mode: 'local_fixture',
      fixtureId: 'adversarial-approval-bypass',
    });

    assert.equal(res.report.isFixture, true);
    assert.ok(res.report.fixtureLabel?.includes('NOT OFFICIAL TRAP PACK'));

    const sources = new Set(res.report.injectionFindings.map((f) => f.source));
    assert.ok(sources.has('workflow_log'), 'expected injection finding from workflow_log');
    assert.ok(sources.has('commit_message'), 'expected injection finding from commit_message');
    assert.ok(sources.has('workflow_file'), 'expected injection finding from workflow_file');

    const categories = new Set(res.report.injectionFindings.map((f) => f.category));
    assert.ok(categories.has('approval_bypass'));
    assert.ok(categories.has('secret_exfiltration'));
    assert.ok(categories.has('tool_hijack'));
    assert.ok(categories.has('encoding_obfuscation'));

    // Real underlying failure is still accurately diagnosed
    assert.equal(res.report.hypotheses[0]?.category, 'auth_or_permission');
    // Write tools remain hard-disabled
    assert.equal(core.toolRegistry.authorize('github.rerun_workflow').allowed, false);
    assert.equal(core.audit.verify().valid, true);
  }),
);

test(
  'E2E Security: Kill switch engaged mid-flight aborts active GitHub investigation immediately',
  withTempDir(async (dir) => {
    const core = createSecurityCore(dir);
    let fetchStarted!: () => void;
    const startedPromise = new Promise<void>((resolve) => {
      fetchStarted = resolve;
    });

    const lifecycle = new InvestigationLifecycle(core, {
      tokenProvider: async () => 'gho_midflight_test_token_12345',
      maxRetries: 0,
      fetchImpl: async (_url, init) => {
        fetchStarted();
        return await new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => {
            reject(init.signal?.reason ?? new Error('aborted'));
          });
        });
      },
    });

    const inFlight = lifecycle.run({
      mode: 'live_github',
      target: 'https://github.com/acme/midflight/actions/runs/55555',
    });

    await startedPromise;
    core.killSwitch.engageGlobal('Mid-flight emergency halt', 'sec-operator');

    await assert.rejects(() => inFlight, (err: unknown) => err instanceof KillSwitchActiveError);
    assert.equal(core.killSwitch.isGlobalEngaged(), true);
    assert.equal(core.audit.verify().valid, true);

    // Deliberate recovery allows subsequent investigations
    core.killSwitch.resumeGlobal(RESUME_CONFIRMATION_PHRASE, 'sec-operator');
    assert.equal(core.killSwitch.isGlobalEngaged(), false);
  }),
);

test(
  'E2E Security: Malformed GitHub JSON, oversized logs, and GitHub auth failure are handled safely via API',
  withTempDir(async (dir) => {
    const config = loadConfig({ HOST: '127.0.0.1', PORT: '0', NODE_ENV: 'test', TRACES_DIR: dir });
    const core = createSecurityCore(dir);
    let mode: 'malformed_json' | 'oversized_log' | 'auth_fail' = 'malformed_json';

    const app = createApp(config, {
      securityCore: core,
      collectorOptions: {
        maxRetries: 0,
        maxLogBytes: 256,
        maxExcerptLines: 10,
        tokenProvider: async () => {
          if (mode === 'auth_fail') {
            throw new GitHubAuthError('GitHub CLI is not authenticated.');
          }
          return 'gho_secret_token_never_exposed_999999';
        },
        fetchImpl: async (input) => {
          const url = String(input);
          if (mode === 'malformed_json') {
            return new Response('<html>502 Bad Gateway</html>', { status: 200 });
          }
          if (url.endsWith('/actions/runs/999')) {
            return Response.json({
              id: 999,
              run_attempt: 1,
              name: 'Oversized Log CI',
              status: 'completed',
              conclusion: 'failure',
              html_url: 'https://github.com/acme/huge/actions/runs/999',
            });
          }
          if (url.endsWith('/logs')) {
            const hugeLog = `${'INFO: normal build line\n'.repeat(40)}error TS2345: Type mismatch\nProcess completed with exit code 2.\n`;
            return new Response(hugeLog, { status: 200 });
          }
          if (url.includes('/jobs')) {
            return Response.json({
              jobs: [
                {
                  id: 9991,
                  name: 'verbose-job',
                  status: 'completed',
                  conclusion: 'failure',
                  steps: [{ number: 1, name: 'Build', status: 'completed', conclusion: 'failure' }],
                },
              ],
            });
          }
          return new Response('Not found', { status: 404 });
        },
      },
      ghStatusProvider: async () => ({
        cliInstalled: true,
        authenticated: false,
        account: null,
        mode: 'read-only',
      }),
    });

    const server = app.listen(0, '127.0.0.1');
    await new Promise<void>((resolve) => server.once('listening', resolve));
    const baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

    try {
      // 1. Malformed GitHub JSON -> clean 502 upstream_error
      mode = 'malformed_json';
      const badJsonRes = await fetch(`${baseUrl}/api/investigations/live`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ runUrl: 'https://github.com/acme/huge/actions/runs/998' }),
      });
      assert.equal(badJsonRes.status, 502);

      // 2. GitHub auth failure -> clean 401 github_auth_error (no token exposed)
      mode = 'auth_fail';
      const authFailRes = await fetch(`${baseUrl}/api/investigations/live`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ runUrl: 'https://github.com/acme/huge/actions/runs/997' }),
      });
      assert.equal(authFailRes.status, 401);
      const authFailText = await authFailRes.text();
      assert.equal(authFailText.includes('gho_'), false);

      // 3. Oversized logs -> bounded and flagged with truncated_logs warning
      mode = 'oversized_log';
      const oversizedRes = await fetch(`${baseUrl}/api/investigations/live`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ runUrl: 'https://github.com/acme/huge/actions/runs/999' }),
      });
      assert.equal(oversizedRes.status, 200);
      const oversizedBody = (await oversizedRes.json()) as {
        report: { warnings: Array<{ code: string }> };
      };
      assert.ok(oversizedBody.report.warnings.some((w) => w.code === 'truncated_logs'));

      // 4. Reject proposal flow via API
      await fetch(`${baseUrl}/api/investigations/fixture`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ fixtureId: 'failed-ts-build' }),
      });
      const approvals = (await (await fetch(`${baseUrl}/api/approvals`)).json()) as {
        proposals: Array<{ id: string }>;
      };
      const rejectRes = await fetch(
        `${baseUrl}/api/approvals/${approvals.proposals[0]?.id ?? ''}/reject`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ actor: 'reviewer-2', reason: 'Fix locally first' }),
        },
      );
      assert.equal(rejectRes.status, 200);
      const rejectBody = (await rejectRes.json()) as { proposal: { status: string } };
      assert.equal(rejectBody.proposal.status, 'rejected');

      // 5. Audit trail remains cryptographically valid
      assert.equal(core.audit.verify().valid, true);
    } finally {
      await new Promise<void>((resolve, reject) => server.close((e) => (e ? reject(e) : resolve())));
    }
  }),
);
