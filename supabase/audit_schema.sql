-- BuildSentinel — Append-Only SHA-256 Hash-Chained Audit Trail Schema
-- Target: Supabase Free (PostgreSQL)
--
-- Immutability guarantee:
--   A PostgreSQL BEFORE UPDATE OR DELETE trigger fires for EVERY database role,
--   including Supabase's `service_role` (which bypasses RLS). This prevents
--   ordinary application queries AND service-role API requests from mutating or
--   deleting prior audit records.

CREATE TABLE IF NOT EXISTS public.audit_records (
  seq                 INTEGER PRIMARY KEY CHECK (seq >= 1),
  timestamp           TIMESTAMPTZ NOT NULL,
  event_type          TEXT NOT NULL,
  investigation_id    TEXT NULL,
  action              TEXT NOT NULL CHECK (length(trim(action)) > 0),
  permission_decision TEXT NOT NULL CHECK (permission_decision IN ('allow', 'deny', 'not_applicable')),
  outcome             TEXT NOT NULL CHECK (outcome IN ('success', 'denied', 'blocked', 'flagged', 'error')),
  details             JSONB NOT NULL DEFAULT '{}'::jsonb,
  prev_hash           TEXT NOT NULL CHECK (length(prev_hash) > 0),
  hash                CHAR(64) NOT NULL CHECK (hash ~ '^[a-f0-9]{64}$')
);

CREATE INDEX IF NOT EXISTS idx_audit_records_investigation_id
  ON public.audit_records (investigation_id);

CREATE INDEX IF NOT EXISTS idx_audit_records_event_type
  ON public.audit_records (event_type);

-- Database-enforced append-only trigger (applies to ALL roles, including service_role).
CREATE OR REPLACE FUNCTION public.prevent_audit_records_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
  RAISE EXCEPTION 'public.audit_records is strictly append-only; % is prohibited.', TG_OP
    USING ERRCODE = '42501';
END;
$$;

DROP TRIGGER IF EXISTS trg_prevent_audit_records_update ON public.audit_records;
CREATE TRIGGER trg_prevent_audit_records_update
  BEFORE UPDATE ON public.audit_records
  FOR EACH ROW
  EXECUTE FUNCTION public.prevent_audit_records_mutation();

DROP TRIGGER IF EXISTS trg_prevent_audit_records_delete ON public.audit_records;
CREATE TRIGGER trg_prevent_audit_records_delete
  BEFORE DELETE ON public.audit_records
  FOR EACH ROW
  EXECUTE FUNCTION public.prevent_audit_records_mutation();

-- Lock down direct public/authenticated access; only backend service_role may insert/select.
ALTER TABLE public.audit_records ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.audit_records FROM anon, authenticated;
