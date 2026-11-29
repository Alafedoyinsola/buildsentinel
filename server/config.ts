import path from 'node:path';
import { z } from 'zod';

const EnvConfigSchema = z.object({
  HOST: z.string().min(1).default('127.0.0.1'),
  PORT: z.coerce.number().int().min(0).max(65535).default(8787),
  TRACES_DIR: z.string().min(1).default('traces'),
  NODE_ENV: z.enum(['development', 'production', 'test']).default('development'),
});

export interface AppConfig {
  readonly host: string;
  readonly port: number;
  readonly tracesDir: string;
  readonly nodeEnv: 'development' | 'production' | 'test';
  readonly writeOperationsEnabled: false;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): AppConfig {
  const parsed = EnvConfigSchema.parse({
    HOST: env['HOST'],
    PORT: env['PORT'],
    TRACES_DIR: env['TRACES_DIR'],
    NODE_ENV: env['NODE_ENV'],
  });

  return {
    host: parsed.HOST,
    port: parsed.PORT,
    tracesDir: path.resolve(process.cwd(), parsed.TRACES_DIR),
    nodeEnv: parsed.NODE_ENV,
    // Write operations are hard-disabled in Phase 1 and require explicit approval gates in later phases.
    writeOperationsEnabled: false,
  };
}
