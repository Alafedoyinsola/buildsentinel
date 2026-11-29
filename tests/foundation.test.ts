import assert from 'node:assert/strict';
import type { AddressInfo } from 'node:net';
import test from 'node:test';
import { createApp } from '../server/app.js';
import { loadConfig } from '../server/config.js';
import { HealthResponseSchema } from '../shared/types.js';

test('loadConfig enforces safe local defaults and read-only posture', () => {
  const config = loadConfig({});
  assert.equal(config.host, '127.0.0.1');
  assert.equal(config.port, 8787);
  assert.equal(config.writeOperationsEnabled, false);
  assert.equal(config.nodeEnv, 'development');
});

test('GET /api/health returns validated security posture and headers', async () => {
  const config = loadConfig({ HOST: '127.0.0.1', PORT: '0', NODE_ENV: 'test' });
  const app = createApp(config);

  const server = app.listen(0, '127.0.0.1');
  await new Promise<void>((resolve) => server.once('listening', resolve));

  try {
    const address = server.address() as AddressInfo;
    const baseUrl = `http://127.0.0.1:${address.port}`;

    const healthRes = await fetch(`${baseUrl}/api/health`);
    assert.equal(healthRes.status, 200);
    assert.equal(healthRes.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(healthRes.headers.get('x-frame-options'), 'DENY');
    assert.equal(healthRes.headers.get('x-powered-by'), null);

    const parsed = HealthResponseSchema.parse(await healthRes.json());
    assert.equal(parsed.service, 'BuildSentinel');
    assert.equal(parsed.status, 'ok');
    assert.equal(parsed.securityPosture.readOnlyDefault, true);
    assert.equal(parsed.securityPosture.humanApprovalRequired, true);
    assert.equal(parsed.securityPosture.writeOperationsEnabled, false);

    const missingRes = await fetch(`${baseUrl}/api/does-not-exist`);
    assert.equal(missingRes.status, 404);
    const missingBody = (await missingRes.json()) as { error: string };
    assert.equal(missingBody.error, 'not_found');
  } finally {
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
  }
});
