import { createApp } from './app.js';
import { loadConfig } from './config.js';
import { createSecurityCoreFromConfig } from './security/index.js';

async function main(): Promise<void> {
  const config = loadConfig();
  const securityCore = createSecurityCoreFromConfig(config);

  // Fail closed on startup if the configured audit store (e.g., Supabase) is unreachable.
  await securityCore.audit.init();

  const app = createApp(config, { securityCore });

  const server = app.listen(config.port, config.host, () => {
    console.log(
      `[BuildSentinel] Server listening on http://${config.host}:${config.port} (mode=${config.nodeEnv}, auditStore=${config.auditStore}, readOnlyDefault=true)`,
    );
  });

  function shutdown(signal: string): void {
    console.log(`[BuildSentinel] Received ${signal}; shutting down gracefully.`);
    server.close(() => {
      process.exit(0);
    });
  }

  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
}

main().catch((err) => {
  console.error(
    `[BuildSentinel] Startup aborted (fail-closed): ${err instanceof Error ? err.message : String(err)}`,
  );
  process.exit(1);
});
