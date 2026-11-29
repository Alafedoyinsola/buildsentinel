import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  AuditRecordSchema,
  type AuditEventType,
  type AuditOutcome,
  type AuditRecord,
  type AuditVerificationError,
  type AuditVerificationResult,
  type PermissionDecision,
} from '../../shared/security.js';

export const GENESIS_HASH = 'GENESIS';

export class AuditPersistenceError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = 'AuditPersistenceError';
  }
}

export interface AppendAuditInput {
  readonly eventType: AuditEventType;
  readonly investigationId?: string | null;
  readonly action: string;
  readonly permissionDecision: PermissionDecision;
  readonly outcome: AuditOutcome;
  readonly details?: Record<string, unknown>;
}

/**
 * Common append-only audit store interface implemented by both local file
 * (`AuditTrail`) and persistent Supabase (`SupabaseAuditTrail`) backends.
 * Intentionally exposes no edit, overwrite, or delete operations.
 */
export interface AuditStore {
  readonly backend: 'file' | 'supabase';
  init(): Promise<void>;
  append(input: AppendAuditInput): AuditRecord;
  flush(): Promise<void>;
  readAll(): readonly AuditRecord[];
  readAllAsync(): Promise<readonly AuditRecord[]>;
  verify(): AuditVerificationResult;
  verifyAsync(): Promise<AuditVerificationResult>;
}

const SENSITIVE_KEY_PATTERN =
  /token|secret|password|passwd|apikey|api_key|authorization|cookie|credential|private[_-]?key|session/i;

const SECRET_VALUE_PATTERNS: readonly RegExp[] = [
  /gh[pousr]_[A-Za-z0-9_]{10,}/g,
  /github_pat_[A-Za-z0-9_]{10,}/g,
  /\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi,
  /\bBasic\s+[A-Za-z0-9+/=]{8,}/gi,
  /\bsk-[A-Za-z0-9_-]{12,}/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
];

export function redactString(value: string): string {
  let sanitized = value;
  for (const pattern of SECRET_VALUE_PATTERNS) {
    sanitized = sanitized.replace(pattern, '[REDACTED]');
  }
  return sanitized;
}

function sanitizeValue(value: unknown, depth = 0): unknown {
  if (depth > 6) {
    return '[TRUNCATED]';
  }
  if (typeof value === 'string') {
    return redactString(value);
  }
  if (value === null || typeof value === 'number' || typeof value === 'boolean') {
    return value;
  }
  if (Array.isArray(value)) {
    return value.slice(0, 50).map((item) => sanitizeValue(item, depth + 1));
  }
  if (typeof value === 'object') {
    const out: Record<string, unknown> = {};
    const entries = Object.entries(value as Record<string, unknown>).sort(([a], [b]) =>
      a.localeCompare(b),
    );
    for (const [k, v] of entries) {
      out[k] = SENSITIVE_KEY_PATTERN.test(k) ? '[REDACTED]' : sanitizeValue(v, depth + 1);
    }
    return out;
  }
  return String(value);
}

export function sanitizeDetails(details?: Record<string, unknown>): Record<string, unknown> {
  if (!details) {
    return {};
  }
  return sanitizeValue(details, 0) as Record<string, unknown>;
}

function canonicalPayloadForHash(record: Omit<AuditRecord, 'hash'>): string {
  return JSON.stringify({
    seq: record.seq,
    timestamp: record.timestamp,
    eventType: record.eventType,
    investigationId: record.investigationId,
    action: record.action,
    permissionDecision: record.permissionDecision,
    outcome: record.outcome,
    details: sanitizeDetails(record.details),
    prevHash: record.prevHash,
  });
}

export function computeRecordHash(record: Omit<AuditRecord, 'hash'>): string {
  return crypto.createHash('sha256').update(canonicalPayloadForHash(record), 'utf8').digest('hex');
}

export function verifyAuditRecords(rawRecords: readonly unknown[]): AuditVerificationResult {
  const errors: AuditVerificationError[] = [];
  let expectedSeq = 1;
  let expectedPrevHash = GENESIS_HASH;
  let lastValidHash: string | null = null;

  for (let i = 0; i < rawRecords.length; i += 1) {
    const lineNumber = i + 1;
    const parsed = AuditRecordSchema.safeParse(rawRecords[i]);
    if (!parsed.success) {
      errors.push({
        line: lineNumber,
        reason: `Schema validation failed: ${parsed.error.issues[0]?.message ?? 'invalid record'}`,
      });
      expectedSeq += 1;
      continue;
    }

    const record = parsed.data;

    if (record.seq !== expectedSeq) {
      errors.push({
        line: lineNumber,
        reason: `Sequence mismatch: expected ${expectedSeq}, found ${record.seq} (possible missing or reordered record).`,
      });
    }

    if (record.prevHash !== expectedPrevHash) {
      errors.push({
        line: lineNumber,
        reason: `Hash chain broken: expected prevHash ${expectedPrevHash}, found ${record.prevHash}.`,
      });
    }

    const { hash, ...withoutHash } = record;
    const recomputed = computeRecordHash(withoutHash);
    if (recomputed !== hash) {
      errors.push({
        line: lineNumber,
        reason: 'Record hash mismatch (content tampering detected).',
      });
    }

    expectedSeq = record.seq + 1;
    expectedPrevHash = record.hash;
    lastValidHash = record.hash;
  }

  return {
    valid: errors.length === 0,
    recordCount: rawRecords.length,
    lastHash: lastValidHash,
    errors,
  };
}

/**
 * Local append-only JSONL audit trail with SHA-256 hash chaining.
 * Used for local development and tests. Intentionally exposes no edit or delete operations.
 */
export class AuditTrail implements AuditStore {
  public readonly backend = 'file' as const;
  public readonly filePath: string;
  private lastSeq = 0;
  private lastHash: string = GENESIS_HASH;

  public constructor(filePath: string) {
    if (!filePath || typeof filePath !== 'string') {
      throw new Error('AuditTrail requires a valid filePath.');
    }
    this.filePath = path.resolve(filePath);
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    this.hydrateTailState();
  }

  public async init(): Promise<void> {
    this.hydrateTailState();
  }

  public async flush(): Promise<void> {
    // Synchronous appendFileSync writes are already durable on return.
  }

  private hydrateTailState(): void {
    if (!fs.existsSync(this.filePath)) {
      return;
    }
    const raw = fs.readFileSync(this.filePath, 'utf8');
    const lines = raw.split(/\r?\n/).filter((line) => line.trim().length > 0);
    if (lines.length === 0) {
      return;
    }
    const lastLine = lines[lines.length - 1];
    if (!lastLine) {
      return;
    }
    try {
      const parsed = AuditRecordSchema.parse(JSON.parse(lastLine));
      this.lastSeq = parsed.seq;
      this.lastHash = parsed.hash;
    } catch {
      // Preserve file untouched so verify() can report exact corruption details.
      this.lastSeq = lines.length;
      this.lastHash = 'CORRUPTED_TAIL';
    }
  }

  public append(input: AppendAuditInput): AuditRecord {
    const action = redactString(input.action.trim());
    if (!action) {
      throw new Error('Audit record action must be a non-empty string.');
    }

    const baseRecord: Omit<AuditRecord, 'hash'> = {
      seq: this.lastSeq + 1,
      timestamp: new Date().toISOString(),
      eventType: input.eventType,
      investigationId: input.investigationId ?? null,
      action,
      permissionDecision: input.permissionDecision,
      outcome: input.outcome,
      details: sanitizeDetails(input.details),
      prevHash: this.lastHash,
    };

    const hash = computeRecordHash(baseRecord);
    const fullRecord: AuditRecord = AuditRecordSchema.parse({
      ...baseRecord,
      hash,
    });

    fs.appendFileSync(this.filePath, `${JSON.stringify(fullRecord)}\n`, {
      encoding: 'utf8',
      flag: 'a',
    });

    this.lastSeq = fullRecord.seq;
    this.lastHash = fullRecord.hash;
    return fullRecord;
  }

  public readAll(): readonly AuditRecord[] {
    if (!fs.existsSync(this.filePath)) {
      return [];
    }
    const raw = fs.readFileSync(this.filePath, 'utf8');
    const lines = raw.split(/\r?\n/).filter((line) => line.trim().length > 0);
    return lines.map((line) => AuditRecordSchema.parse(JSON.parse(line)));
  }

  public async readAllAsync(): Promise<readonly AuditRecord[]> {
    return this.readAll();
  }

  public verify(): AuditVerificationResult {
    if (!fs.existsSync(this.filePath)) {
      return { valid: true, recordCount: 0, lastHash: null, errors: [] };
    }

    const raw = fs.readFileSync(this.filePath, 'utf8');
    const lines = raw.split(/\r?\n/).filter((line) => line.trim().length > 0);
    const errors: AuditVerificationError[] = [];

    let expectedSeq = 1;
    let expectedPrevHash = GENESIS_HASH;
    let lastValidHash: string | null = null;

    for (let i = 0; i < lines.length; i += 1) {
      const lineNumber = i + 1;
      const line = lines[i] ?? '';

      let parsedJson: unknown;
      try {
        parsedJson = JSON.parse(line);
      } catch {
        errors.push({ line: lineNumber, reason: 'Malformed JSON record.' });
        expectedSeq += 1;
        continue;
      }

      const parsed = AuditRecordSchema.safeParse(parsedJson);
      if (!parsed.success) {
        errors.push({
          line: lineNumber,
          reason: `Schema validation failed: ${parsed.error.issues[0]?.message ?? 'invalid record'}`,
        });
        expectedSeq += 1;
        continue;
      }

      const record = parsed.data;

      if (record.seq !== expectedSeq) {
        errors.push({
          line: lineNumber,
          reason: `Sequence mismatch: expected ${expectedSeq}, found ${record.seq} (possible missing or reordered record).`,
        });
      }

      if (record.prevHash !== expectedPrevHash) {
        errors.push({
          line: lineNumber,
          reason: `Hash chain broken: expected prevHash ${expectedPrevHash}, found ${record.prevHash}.`,
        });
      }

      const { hash, ...withoutHash } = record;
      const recomputed = computeRecordHash(withoutHash);
      if (recomputed !== hash) {
        errors.push({
          line: lineNumber,
          reason: 'Record hash mismatch (content tampering detected).',
        });
      }

      expectedSeq = record.seq + 1;
      expectedPrevHash = record.hash;
      lastValidHash = record.hash;
    }

    return {
      valid: errors.length === 0,
      recordCount: lines.length,
      lastHash: lastValidHash,
      errors,
    };
  }

  public async verifyAsync(): Promise<AuditVerificationResult> {
    return this.verify();
  }
}
