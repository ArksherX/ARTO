-- Phase 8: Canonical session_id on vestigia_events
--
-- session_id was previously carried inside evidence.metadata.session_id or
-- evidence.contract_event.request.session_id. This makes it a first-class
-- column so the correlator can filter without a full-table JSON scan.
--
-- Safe to run multiple times (IF NOT EXISTS / IF NOT EXISTS).

ALTER TABLE vestigia_events
  ADD COLUMN IF NOT EXISTS session_id VARCHAR(255);

CREATE INDEX IF NOT EXISTS idx_vestigia_events_session_id
  ON vestigia_events (session_id)
  WHERE session_id IS NOT NULL;
