import { createApp } from './app.js';
import { loadConfig } from './config.js';

const config = loadConfig();
const app = createApp(config);

const server = app.listen(config.port, config.host, () => {
  console.log(
    `[BuildSentinel] Server listening on http://${config.host}:${config.port} (mode=${config.nodeEnv}, readOnlyDefault=true)`,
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
