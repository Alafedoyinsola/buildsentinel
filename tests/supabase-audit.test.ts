import assert from 'node:assert/strict';
import fs from 'node:fs';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import test from 'node:test';
import { createApp } from '../server/app.js';
import { loadConfig } from '../server/config.js';
import {
  AuditPersistenceError,
  SupabaseAuditTrail,
  createSecurityCoreWithAudit,
} from '../server/security/index.js';

interface StoredRow {
  seq: number;
  timestamp: string;
  event_type: string;
  investigation_id: string | null;
  action: string;
  permission_decision: string;
  outcome: string;
  details: Record<string, unknown>;
  prev_hash: string;
  hash: string;
}

function createMockSupabaseFetch(options?: { failPosts?: boolean; delayMs?: number }) {
  const rows: StoredRow[] = [];
  const postOrder: number[] = [];

  const mockFetch: typeof fetch = async (input, init) => {
    const url = String(input);
    const method = init?.method ?? 'GET';

    if (method === 'POST') {
      if (options?.delayMs) {
        await new Promise((r) => setTimeout(r, options.delayMs));
      }
      if (options?.failPosts) {
        return new Response('Internal DB Error', { status: 500 });
      }
      const body = JSON.parse(String(init?.body ?? '{}')) as StoredRow;
      if (rows.some((r) => r.seq === body.seq)) {
        return new Response('duplicate key value violates unique constraint', { status: 409 });
      }
      rows.push(body);
      postOrder.push(body.seq);
      return new Response(null, { status: 201 });
    }

    if (method === 'GET') {
      if (url.includes('order=seq.desc') && url.includes('limit=1')) {
        const sorted = [...rows].sort((a, b) => b.seq - a.seq);
        return Response.json(sorted.slice(0, 1).map((r) => ({ seq: r.seq, hash: r.hash })));
      }
      const sortedAsc = [...rows].sort((a, b) => a.seq - b.seq);
      return Response.json(sortedAsc);
    }

    return new Response('Method Not Allowed', { status: 405 });
  };

  return { rows, postOrder, mockFetch };
}

test('loadConfig enforces fail-closed Supabase configuration and prohibits ephemeral file mode on Render', () => {
  // Local dev default preserves file mode
  const local = loadConfig({});
  assert.equal(local.auditStore, 'file');

  // AUDIT_STORE=supabase without credentials fails closed
  assert.throws(
    () => loadConfig({ AUDIT_STORE: 'supabase' }),
    /Refusing to fall back to ephemeral local file storage/i,
  );

  // Non-HTTPS SUPABASE_URL fails closed
  assert.throws(
    () =>
      loadConfig({
        AUDIT_STORE: 'supabase',
        SUPABASE_URL: 'http://insecure.supabase.co',
        SUPABASE_SERVICE_ROLE_KEY: 'test-key',
      }),
    /must use https/i,
  );

  // Render Free refuses AUDIT_STORE=file explicitly
  assert.throws(
    () => loadConfig({ RENDER: 'true', AUDIT_STORE: 'file', NODE_ENV: 'production' }),
    /AUDIT_STORE=file is prohibited on Render/i,
  );

  // Render with valid Supabase config succeeds
  const renderCfg = loadConfig({
    RENDER: 'true',
    NODE_ENV: 'production',
    SUPABASE_URL: 'https://demo.supabase.co',
    SUPABASE_SERVICE_ROLE_KEY: 'service-role-test-key',
  });
  assert.equal(renderCfg.auditStore, 'supabase');
  assert.equal(renderCfg.writeOperationsEnabled, false);
});

test('SupabaseAuditTrail serializes concurrent writes, redacts secrets, survives restarts, and detects tampering or gaps', async () => {
  const { rows, postOrder, mockFetch } = createMockSupabaseFetch({ delayMs: 5 });

  const store1 = new SupabaseAuditTrail({
    supabaseUrl: 'https://demo.supabase.co',
    serviceRoleKey: 'service-role-secret-key',
    fetchImpl: mockFetch,
  });
  await store1.init();

  // Burst 4 concurrent appends including a secret in details/action
  store1.append({
    eventType: 'system',
    action: 'boot ghp_1234567890abcdef1234567890',
    permissionDecision: 'not_applicable',
    outcome: 'success',
    details: { token: 'never-store-this', safe: 'ok' },
  });
  store1.append({
    eventType: 'permission_check',
    investigationId: 'org/repo#1@1',
    action: 'tool.authorize:github.get_workflow_run',
    permissionDecision: 'allow',
    outcome: 'success',
  });
  store1.append({
    eventType: 'permission_check',
    investigationId: 'org/repo#1@1',
    action: 'tool.authorize:github.create_issue_comment',
    permissionDecision: 'deny',
    outcome: 'denied',
  });
  store1.append({
    eventType: 'injection_detected',
    investigationId: 'org/repo#1@1',
    action: 'prompt_injection.scan:workflow_log',
    permissionDecision: 'not_applicable',
    outcome: 'flagged',
  });

  await store1.flush();
  assert.deepEqual(postOrder, [1, 2, 3, 4]);

  // Verify secrets were redacted before hitting Supabase
  const serializedDb = JSON.stringify(rows);
  assert.equal(serializedDb.includes('ghp_1234567890abcdef1234567890'), false);
  assert.equal(serializedDb.includes('never-store-this'), false);

  // Simulate Render Free restart: fresh instance hydrates tail from Supabase and continues chain
  const store2 = new SupabaseAuditTrail({
    supabaseUrl: 'https://demo.supabase.co',
    serviceRoleKey: 'service-role-secret-key',
    fetchImpl: mockFetch,
  });
  await store2.init();
  const fifth = store2.append({
    eventType: 'system',
    action: 'post_restart_event',
    permissionDecision: 'not_applicable',
    outcome: 'success',
  });
  assert.equal(fifth.seq, 5);
  assert.equal(fifth.prevHash, rows[3]?.hash);

  const validCheck = await store2.verifyAsync();
  assert.equal(validCheck.valid, true);
  assert.equal(validCheck.recordCount, 5);

  // Tamper test: mutate record #3 in DB -> hash mismatch detected
  const originalAction = rows[2]!.action;
  rows[2]!.action = 'tampered_action';
  const tamperedCheck = await store2.verifyAsync();
  assert.equal(tamperedCheck.valid, false);
  assert.ok(tamperedCheck.errors.some((e) => /hash mismatch/i.test(e.reason)));
  rows[2]!.action = originalAction;

  // Missing-record gap test: remove record #2 -> sequence gap & broken chain detected
  rows.splice(1, 1);
  const gapCheck = await store2.verifyAsync();
  assert.equal(gapCheck.valid, false);
  assert.ok(gapCheck.errors.some((e) => /Sequence mismatch/i.test(e.reason)));
  assert.ok(gapCheck.errors.some((e) => /Hash chain broken/i.test(e.reason)));
});

test('Supabase write failure rejects flush and prevents API from reporting operation as successfully audited', async () => {
  const { mockFetch } = createMockSupabaseFetch({ failPosts: true });
  const failingStore = new SupabaseAuditTrail({
    supabaseUrl: 'https://demo.supabase.co',
    serviceRoleKey: 'service-role-secret-key',
    fetchImpl: mockFetch,
  });
  await failingStore.init();

  const core = createSecurityCoreWithAudit(failingStore);
  const config = loadConfig({
    HOST: '127.0.0.1',
    PORT: '0',
    NODE_ENV: 'test',
    AUDIT_STORE: 'supabase',
    SUPABASE_URL: 'https://demo.supabase.co',
    SUPABASE_SERVICE_ROLE_KEY: 'service-role-secret-key',
  });

  const app = createApp(config, { securityCore: core });
  const server = app.listen(0, '127.0.0.1');
  await new Promise<void>((resolve) => server.once('listening', resolve));
  const baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

  try {
    const res = await fetch(`${baseUrl}/api/kill-switch/engage`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ reason: 'Audit failure test', actor: 'operator' }),
    });
    assert.equal(res.status, 503);
    const body = (await res.json()) as { error: string };
    assert.equal(body.error, 'audit_persistence_error');

    // Direct flush check also rejects with AuditPersistenceError
    failingStore.append({
      eventType: 'system',
      action: 'direct_fail',
      permissionDecision: 'not_applicable',
      outcome: 'success',
    });
    await assert.rejects(() => failingStore.flush(), AuditPersistenceError);
  } finally {
    await new Promise<void>((resolve, reject) => server.close((e) => (e ? reject(e) : resolve())));
  }
});

test('supabase/audit_schema.sql enforces trigger-level immutability for all roles including service_role', () => {
  const sql = fs.readFileSync(path.resolve(process.cwd(), 'supabase/audit_schema.sql'), 'utf8');
  assert.match(sql, /BEFORE UPDATE/i);
  assert.match(sql, /BEFORE DELETE/i);
  assert.match(sql, /RAISE EXCEPTION/i);
  assert.match(sql, /ENABLE ROW LEVEL SECURITY/i);
  assert.match(sql, /REVOKE ALL ON TABLE public\.audit_records FROM anon, authenticated/i);
});
