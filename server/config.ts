import path from 'node:path';
import { z } from 'zod';

const EnvConfigSchema = z.object({
  HOST: z.string().min(1).default('127.0.0.1'),
  PORT: z.coerce.number().int().min(0).max(65535).default(8787),
  TRACES_DIR: z.string().min(1).default('traces'),
  NODE_ENV: z.enum(['development', 'production', 'test']).default('development'),
  AUDIT_STORE: z.enum(['file', 'supabase']).optional(),
  SUPABASE_URL: z.string().optional(),
  SUPABASE_SERVICE_ROLE_KEY: z.string().optional(),
  RENDER: z.string().optional(),
});

export interface AppConfig {
  readonly host: string;
  readonly port: number;
  readonly tracesDir: string;
  readonly nodeEnv: 'development' | 'production' | 'test';
  readonly auditStore: 'file' | 'supabase';
  readonly supabaseUrl: string | undefined;
  readonly supabaseServiceRoleKey: string | undefined;
  readonly writeOperationsEnabled: false;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): AppConfig {
  const parsed = EnvConfigSchema.parse({
    HOST: env['HOST'],
    PORT: env['PORT'],
    TRACES_DIR: env['TRACES_DIR'],
    NODE_ENV: env['NODE_ENV'],
    AUDIT_STORE: env['AUDIT_STORE'],
    SUPABASE_URL: env['SUPABASE_URL'],
    SUPABASE_SERVICE_ROLE_KEY: env['SUPABASE_SERVICE_ROLE_KEY'],
    RENDER: env['RENDER'],
  });

  const isRender = parsed.RENDER === 'true';
  const requestedStore = parsed.AUDIT_STORE ?? (isRender ? 'supabase' : 'file');

  // Fail closed on Render (ephemeral filesystem): never allow local file audit storage on Render.
  if (isRender && requestedStore !== 'supabase') {
    throw new Error(
      'AUDIT_STORE=file is prohibited on Render (ephemeral filesystem). Configure AUDIT_STORE=supabase with SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY.',
    );
  }

  let supabaseUrl: string | undefined;
  let supabaseServiceRoleKey: string | undefined;

  if (requestedStore === 'supabase') {
    const rawUrl = parsed.SUPABASE_URL?.trim();
    const rawKey = parsed.SUPABASE_SERVICE_ROLE_KEY?.trim();

    if (!rawUrl || !rawKey) {
      throw new Error(
        'AUDIT_STORE=supabase requires both SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY. Refusing to fall back to ephemeral local file storage.',
      );
    }

    let validUrl: URL;
    try {
      validUrl = new URL(rawUrl);
    } catch {
      throw new Error('SUPABASE_URL must be a valid https:// URL.');
    }
    if (validUrl.protocol !== 'https:') {
      throw new Error('SUPABASE_URL must use https://.');
    }

    supabaseUrl = validUrl.origin;
    supabaseServiceRoleKey = rawKey;
  }

  return {
    host: parsed.HOST,
    port: parsed.PORT,
    tracesDir: path.resolve(process.cwd(), parsed.TRACES_DIR),
    nodeEnv: parsed.NODE_ENV,
    auditStore: requestedStore,
    supabaseUrl,
    supabaseServiceRoleKey,
    // Write operations are hard-disabled by default.
    writeOperationsEnabled: false,
  };
}
