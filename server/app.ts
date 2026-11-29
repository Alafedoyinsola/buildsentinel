import fs from 'node:fs';
import path from 'node:path';
import express, { type Express, type NextFunction, type Request, type Response } from 'express';
import { HealthResponseSchema, type HealthResponse } from '../shared/types.js';
import type { AppConfig } from './config.js';
import { InvestigationLifecycle } from './engine/lifecycle.js';
import type { GhCliConnectionStatus } from './github/auth.js';
import type { GitHubCollectorOptions } from './github/collector.js';
import { createApiRouter } from './routes/api.js';
import { createSecurityCoreFromConfig, type SecurityCore } from './security/index.js';

export const APP_VERSION = '0.1.0';

export interface CreateAppOptions {
  readonly securityCore?: SecurityCore;
  readonly collectorOptions?: Omit<GitHubCollectorOptions, 'toolRegistry'>;
  readonly ghStatusProvider?: () => Promise<GhCliConnectionStatus>;
}

export function createApp(
  config: AppConfig,
  securityOrOptions?: SecurityCore | CreateAppOptions,
): Express {
  const app = express();
  const startedAt = Date.now();

  const opts: CreateAppOptions =
    securityOrOptions && 'audit' in securityOrOptions
      ? { securityCore: securityOrOptions }
      : (securityOrOptions ?? {});

  const security = opts.securityCore ?? createSecurityCoreFromConfig(config);
  const lifecycle = new InvestigationLifecycle(security, opts.collectorOptions);

  app.disable('x-powered-by');
  app.use(express.json({ limit: '256kb' }));

  // Baseline security headers for all responses.
  app.use((_req: Request, res: Response, next: NextFunction) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    next();
  });

  app.get('/api/health', (_req: Request, res: Response) => {
    const payload: HealthResponse = HealthResponseSchema.parse({
      service: 'BuildSentinel',
      version: APP_VERSION,
      phase: 'phase-1-foundation',
      status: 'ok',
      timestamp: new Date().toISOString(),
      uptimeSeconds: Math.floor((Date.now() - startedAt) / 1000),
      securityPosture: {
        readOnlyDefault: true,
        humanApprovalRequired: true,
        writeOperationsEnabled: config.writeOperationsEnabled,
        killSwitchEngaged: security.killSwitch.isGlobalEngaged(),
        traceDirectoryConfigured:
          config.auditStore === 'supabase' ? true : fs.existsSync(config.tracesDir),
      },
    });
    res.json(payload);
  });

  app.use(
    '/api',
    createApiRouter({
      config,
      security,
      lifecycle,
      ...(opts.ghStatusProvider ? { ghStatusProvider: opts.ghStatusProvider } : {}),
    }),
  );

  // Ensure unknown API routes always return structured JSON 404.
  app.use('/api', (_req: Request, res: Response) => {
    res.status(404).json({
      error: 'not_found',
      message: 'API route not found.',
    });
  });

  // Serve built client assets in production when present.
  const clientDistDir = path.resolve(process.cwd(), 'dist');
  if (fs.existsSync(clientDistDir)) {
    app.use(express.static(clientDistDir));
    app.get('/{*splat}', (_req: Request, res: Response) => {
      res.sendFile(path.join(clientDistDir, 'index.html'));
    });
  }

  // Centralized error handler without leaking internal stack traces.
  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    const message = err instanceof Error ? err.message : 'Unexpected server error';
    res.status(500).json({
      error: 'internal_error',
      message: config.nodeEnv === 'production' ? 'Internal server error.' : message,
    });
  });

  return app;
}
