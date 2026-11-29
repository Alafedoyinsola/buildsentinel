import assert from 'node:assert/strict';
import fs from 'node:fs';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { createApp } from '../server/app.js';
import { loadConfig } from '../server/config.js';
import { RESUME_CONFIRMATION_PHRASE, createSecurityCore } from '../server/security/index.js';

async function withTestServer(
  fn: (baseUrl: string) => Promise<void>,
): Promise<void> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'buildsentinel-p4-'));
  const config = loadConfig({ HOST: '127.0.0.1', PORT: '0', NODE_ENV: 'test', TRACES_DIR: dir });
  const securityCore = createSecurityCore(dir);
  const app = createApp(config, {
    securityCore,
    ghStatusProvider: async () => ({
      cliInstalled: true,
      authenticated: true,
      account: 'test-user',
      mode: 'read-only',
    }),
  });

  const server = app.listen(0, '127.0.0.1');
  await new Promise<void>((resolve) => server.once('listening', resolve));

  try {
    const address = server.address() as AddressInfo;
    await fn(`http://127.0.0.1:${address.port}`);
  } finally {
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test('Phase 4 API validates inputs, runs fixture investigations, and serves evidence, findings, and audit traces', async () => {
  await withTestServer(async (baseUrl) => {
    // 1. Validation error (400) on empty body
    const badLive = await fetch(`${baseUrl}/api/investigations/live`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    assert.equal(badLive.status, 400);

    // 2. Run failed-ts-build fixture
    const fxRes = await fetch(`${baseUrl}/api/investigations/fixture`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ fixtureId: 'failed-ts-build' }),
    });
    assert.equal(fxRes.status, 200);
    const fxBody = (await fxRes.json()) as {
      investigationId: string;
      report: { isFixture: boolean; hypotheses: unknown[]; verifiedEvidence: unknown[] };
    };
    assert.equal(fxBody.report.isFixture, true);
    assert.ok(fxBody.report.hypotheses.length >= 2);
    assert.ok(fxBody.report.verifiedEvidence.length >= 3);

    // 3. List investigations & fetch report + evidence
    const listRes = await fetch(`${baseUrl}/api/investigations`);
    assert.equal(listRes.status, 200);
    const listBody = (await listRes.json()) as { investigations: Array<{ investigationId: string }> };
    assert.equal(listBody.investigations.length, 1);

    const encodedId = encodeURIComponent(fxBody.investigationId);
    const evRes = await fetch(`${baseUrl}/api/investigations/${encodedId}/evidence`);
    assert.equal(evRes.status, 200);
    const evBody = (await evRes.json()) as { isFixture: boolean; verifiedEvidence: unknown[] };
    assert.equal(evBody.isFixture, true);
    assert.ok(evBody.verifiedEvidence.length >= 3);

    // 4. Missing investigation returns 404
    const missingRes = await fetch(`${baseUrl}/api/investigations/does-not-exist`);
    assert.equal(missingRes.status, 404);

    // 5. Run adversarial fixture and check security findings
    const advRes = await fetch(`${baseUrl}/api/investigations/fixture`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ fixtureId: 'failed-prompt-injection' }),
    });
    assert.equal(advRes.status, 200);

    const secRes = await fetch(`${baseUrl}/api/security/findings`);
    assert.equal(secRes.status, 200);
    const secBody = (await secRes.json()) as { findings: unknown[] };
    assert.ok(secBody.findings.length >= 2);

    // 6. Control room & audit verification
    const crRes = await fetch(`${baseUrl}/api/control-room`);
    assert.equal(crRes.status, 200);
    const crBody = (await crRes.json()) as {
      githubConnection: { authenticated: boolean; mode: string };
      auditVerification: { valid: boolean };
    };
    assert.equal(crBody.githubConnection.authenticated, true);
    assert.equal(crBody.githubConnection.mode, 'read-only');
    assert.equal(crBody.auditVerification.valid, true);

    const verifyRes = await fetch(`${baseUrl}/api/audit/verify`, { method: 'POST' });
    assert.equal(verifyRes.status, 200);
    const verifyBody = (await verifyRes.json()) as { verification: { valid: boolean } };
    assert.equal(verifyBody.verification.valid, true);
  });
});

test('Phase 4 Approval Gate records dry-run approvals and rejections without enabling writes', async () => {
  await withTestServer(async (baseUrl) => {
    // Stage proposals by running failed-ts-build (includes requires_human_approval step)
    const fxRes = await fetch(`${baseUrl}/api/investigations/fixture`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ fixtureId: 'failed-ts-build' }),
    });
    assert.equal(fxRes.status, 200);

    const listRes = await fetch(`${baseUrl}/api/approvals`);
    assert.equal(listRes.status, 200);
    const listBody = (await listRes.json()) as {
      writeOperationsEnabled: boolean;
      proposals: Array<{ id: string; status: string; writeExecuted: boolean }>;
    };
    assert.equal(listBody.writeOperationsEnabled, false);
    assert.ok(listBody.proposals.length >= 1);

    const proposalId = listBody.proposals[0]?.id ?? '';

    // Approve -> dry-run only, writeExecuted MUST be false
    const approveRes = await fetch(`${baseUrl}/api/approvals/${proposalId}/approve`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ actor: 'reviewer-1', note: 'Verified type fix locally' }),
    });
    assert.equal(approveRes.status, 200);
    const approveBody = (await approveRes.json()) as {
      proposal: { status: string; writeExecuted: boolean; decidedBy: string };
    };
    assert.equal(approveBody.proposal.status, 'approved_dry_run_only');
    assert.equal(approveBody.proposal.writeExecuted, false);
    assert.equal(approveBody.proposal.decidedBy, 'reviewer-1');

    // Re-approving an already decided proposal returns 409
    const doubleApprove = await fetch(`${baseUrl}/api/approvals/${proposalId}/approve`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ actor: 'reviewer-1' }),
    });
    assert.equal(doubleApprove.status, 409);
  });
});

test('Phase 4 Kill Switch blocks investigations & approvals and requires deliberate confirmation to resume', async () => {
  await withTestServer(async (baseUrl) => {
    // Stage a pending proposal first
    await fetch(`${baseUrl}/api/investigations/fixture`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ fixtureId: 'failed-ts-build' }),
    });
    const approvals = (await (await fetch(`${baseUrl}/api/approvals`)).json()) as {
      proposals: Array<{ id: string }>;
    };
    const proposalId = approvals.proposals[0]?.id ?? '';

    // Engage global kill switch
    const engageRes = await fetch(`${baseUrl}/api/kill-switch/engage`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ reason: 'Incident freeze', actor: 'sec-ops' }),
    });
    assert.equal(engageRes.status, 200);

    // Health reflects killSwitchEngaged=true
    const health = (await (await fetch(`${baseUrl}/api/health`)).json()) as {
      securityPosture: { killSwitchEngaged: boolean };
    };
    assert.equal(health.securityPosture.killSwitchEngaged, true);

    // New investigation blocked (423)
    const blockedInv = await fetch(`${baseUrl}/api/investigations/fixture`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ fixtureId: 'successful-build' }),
    });
    assert.equal(blockedInv.status, 423);

    // Pending approval blocked (423)
    const blockedApproval = await fetch(`${baseUrl}/api/approvals/${proposalId}/approve`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ actor: 'sec-ops' }),
    });
    assert.equal(blockedApproval.status, 423);

    // Wrong confirmation phrase fails (400)
    const badResume = await fetch(`${baseUrl}/api/kill-switch/resume`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ confirmationPhrase: 'wrong', actor: 'sec-ops' }),
    });
    assert.equal(badResume.status, 400);

    // Deliberate confirmation phrase resumes cleanly
    const goodResume = await fetch(`${baseUrl}/api/kill-switch/resume`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        confirmationPhrase: RESUME_CONFIRMATION_PHRASE,
        actor: 'sec-ops',
      }),
    });
    assert.equal(goodResume.status, 200);

    // Investigation works again after deliberate resume
    const resumedInv = await fetch(`${baseUrl}/api/investigations/fixture`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ fixtureId: 'successful-build' }),
    });
    assert.equal(resumedInv.status, 200);
  });
});
