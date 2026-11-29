import {
  AuditRecordSchema,
  type AuditRecord,
  type AuditVerificationResult,
} from '../../shared/security.js';
import {
  AuditPersistenceError,
  GENESIS_HASH,
  computeRecordHash,
  redactString,
  sanitizeDetails,
  verifyAuditRecords,
  type AppendAuditInput,
  type AuditStore,
} from './auditTrail.js';

export interface SupabaseAuditTrailOptions {
  readonly supabaseUrl: string;
  readonly serviceRoleKey: string;
  readonly tableName?: string;
  readonly fetchImpl?: typeof fetch;
  readonly timeoutMs?: number;
}

interface SupabaseAuditRow {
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

function rowToAuditRecord(row: SupabaseAuditRow): unknown {
  return {
    seq: row.seq,
    timestamp: row.timestamp,
    eventType: row.event_type,
    investigationId: row.investigation_id,
    action: row.action,
    permissionDecision: row.permission_decision,
    outcome: row.outcome,
    details: row.details ?? {},
    prevHash: row.prev_hash,
    hash: row.hash,
  };
}

function recordToRow(record: AuditRecord): SupabaseAuditRow {
  return {
    seq: record.seq,
    timestamp: record.timestamp,
    event_type: record.eventType,
    investigation_id: record.investigationId,
    action: record.action,
    permission_decision: record.permissionDecision,
    outcome: record.outcome,
    details: record.details,
    prev_hash: record.prevHash,
    hash: record.hash,
  };
}

/**
 * Append-only SHA-256 hash-chained audit store backed by Supabase PostgreSQL
 * over PostgREST HTTPS (zero extra npm dependencies).
 *
 * - Serializes all writes in a FIFO queue to preserve strict monotonic `seq` and `prevHash`.
 * - Tracks write failures so `flush()` rejects and prevents operations from claiming
 *   successful auditing when persistence fails.
 * - Exposes no update, overwrite, or delete methods (and database triggers prohibit them
 *   even for `service_role`).
 */
export class SupabaseAuditTrail implements AuditStore {
  public readonly backend = 'supabase' as const;

  private readonly restEndpoint: string;
  private readonly serviceRoleKey: string;
  private readonly fetchImpl: typeof fetch;
  private readonly timeoutMs: number;

  private lastSeq = 0;
  private lastHash: string = GENESIS_HASH;
  private initialized = false;
  private writeQueue: Promise<void> = Promise.resolve();
  private lastWriteError: AuditPersistenceError | null = null;
  private cachedRecords: AuditRecord[] = [];

  public constructor(options: SupabaseAuditTrailOptions) {
    let parsedUrl: URL;
    try {
      parsedUrl = new URL(options.supabaseUrl.trim());
    } catch {
      throw new AuditPersistenceError('SUPABASE_URL must be a valid https:// URL.');
    }
    if (parsedUrl.protocol !== 'https:') {
      throw new AuditPersistenceError('SUPABASE_URL must use https://.');
    }

    const key = options.serviceRoleKey.trim();
    if (!key) {
      throw new AuditPersistenceError('SUPABASE_SERVICE_ROLE_KEY is required for SupabaseAuditTrail.');
    }

    const table = options.tableName ?? 'audit_records';
    if (!/^[a-z_][a-z0-9_]*$/.test(table)) {
      throw new AuditPersistenceError(`Invalid audit table name "${table}".`);
    }

    this.restEndpoint = `${parsedUrl.origin}/rest/v1/${table}`;
    this.serviceRoleKey = key;
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.timeoutMs = options.timeoutMs ?? 10_000;
  }

  private headers(extra?: Record<string, string>): Record<string, string> {
    return {
      apikey: this.serviceRoleKey,
      Authorization: `Bearer ${this.serviceRoleKey}`,
      Accept: 'application/json',
      ...extra,
    };
  }

  private async fetchWithTimeout(url: string, init: RequestInit): Promise<Response> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      return await this.fetchImpl(url, { ...init, signal: controller.signal });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'network failure';
      throw new AuditPersistenceError(`Supabase audit store request failed: ${msg}`);
    } finally {
      clearTimeout(timer);
    }
  }

  /**
   * Hydrates tail `seq` and `prevHash` from Supabase so hash chaining survives restarts.
   * Fails closed if Supabase is unreachable or `audit_records` is missing.
   */
  public async init(): Promise<void> {
    const url = `${this.restEndpoint}?select=seq,hash&order=seq.desc&limit=1`;
    const res = await this.fetchWithTimeout(url, {
      method: 'GET',
      headers: this.headers(),
    });

    if (!res.ok) {
      throw new AuditPersistenceError(
        `Failed to initialize Supabase audit store (HTTP ${res.status}). Ensure supabase/audit_schema.sql has been applied and credentials are valid.`,
      );
    }

    const rows = (await res.json()) as Array<{ seq?: unknown; hash?: unknown }>;
    if (!Array.isArray(rows)) {
      throw new AuditPersistenceError('Supabase audit store returned an unexpected response shape.');
    }

    const tail = rows[0];
    if (tail && typeof tail.seq === 'number' && typeof tail.hash === 'string') {
      this.lastSeq = tail.seq;
      this.lastHash = tail.hash;
    } else {
      this.lastSeq = 0;
      this.lastHash = GENESIS_HASH;
    }

    this.lastWriteError = null;
    this.initialized = true;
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

    this.lastSeq = fullRecord.seq;
    this.lastHash = fullRecord.hash;
    this.cachedRecords.push(fullRecord);

    const row = recordToRow(fullRecord);
    this.writeQueue = this.writeQueue.then(async () => {
      try {
        const res = await this.fetchWithTimeout(this.restEndpoint, {
          method: 'POST',
          headers: this.headers({
            'Content-Type': 'application/json',
            Prefer: 'return=minimal',
          }),
          body: JSON.stringify(row),
        });
        if (!res.ok) {
          throw new AuditPersistenceError(
            `Failed to persist audit record #${fullRecord.seq} to Supabase (HTTP ${res.status}).`,
          );
        }
      } catch (err) {
        const persistenceErr =
          err instanceof AuditPersistenceError
            ? err
            : new AuditPersistenceError(
                `Failed to persist audit record #${fullRecord.seq}: ${err instanceof Error ? err.message : 'unknown error'}`,
              );
        this.lastWriteError = persistenceErr;
      }
    });

    return fullRecord;
  }

  /**
   * Awaits all serialized writes and throws `AuditPersistenceError` if any write failed,
   * preventing callers from reporting an operation as successfully audited.
   */
  public async flush(): Promise<void> {
    await this.writeQueue;
    if (this.lastWriteError) {
      const err = this.lastWriteError;
      this.lastWriteError = null;
      throw err;
    }
  }

  public readAll(): readonly AuditRecord[] {
    return [...this.cachedRecords];
  }

  public async readAllAsync(): Promise<readonly AuditRecord[]> {
    await this.flush();
    const rawRows = await this.fetchAllRawRows();
    const parsed = rawRows.map((row) => AuditRecordSchema.parse(rowToAuditRecord(row)));
    this.cachedRecords = parsed;
    return parsed;
  }

  private async fetchAllRawRows(): Promise<SupabaseAuditRow[]> {
    const pageSize = 1000;
    const allRows: SupabaseAuditRow[] = [];
    let offset = 0;

    while (true) {
      const url = `${this.restEndpoint}?select=seq,timestamp,event_type,investigation_id,action,permission_decision,outcome,details,prev_hash,hash&order=seq.asc&limit=${pageSize}&offset=${offset}`;
      const res = await this.fetchWithTimeout(url, {
        method: 'GET',
        headers: this.headers(),
      });

      if (!res.ok) {
        throw new AuditPersistenceError(
          `Failed to read audit records from Supabase (HTTP ${res.status}).`,
        );
      }

      const page = (await res.json()) as SupabaseAuditRow[];
      if (!Array.isArray(page)) {
        throw new AuditPersistenceError('Supabase returned a malformed audit record list.');
      }
      allRows.push(...page);
      if (page.length < pageSize) {
        break;
      }
      offset += pageSize;
    }

    return allRows;
  }

  public verify(): AuditVerificationResult {
    return verifyAuditRecords(this.cachedRecords);
  }

  public async verifyAsync(): Promise<AuditVerificationResult> {
    await this.flush();
    const rawRows = await this.fetchAllRawRows();
    const normalized = rawRows.map((row) => rowToAuditRecord(row));
    const result = verifyAuditRecords(normalized);
    if (result.valid) {
      this.cachedRecords = normalized.map((r) => AuditRecordSchema.parse(r));
    }
    return result;
  }

  public isInitialized(): boolean {
    return this.initialized;
  }
}
