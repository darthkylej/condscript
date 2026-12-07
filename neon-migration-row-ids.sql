-- Per-row ids for meeting_components, STEP 1 of 2 (already run on production 2026-12-07).
-- Adds columns and indexes only. Safe with the older worker still running. Safe to run twice.

BEGIN;

ALTER TABLE meeting_components
  ADD COLUMN IF NOT EXISTS client_id uuid,
  ADD COLUMN IF NOT EXISTS created_at timestamptz NOT NULL DEFAULT now();

-- Existing rows reuse their own id as their client_id.
UPDATE meeting_components SET client_id = id WHERE client_id IS NULL;

ALTER TABLE meeting_components
  ALTER COLUMN client_id SET DEFAULT gen_random_uuid(),
  ALTER COLUMN client_id SET NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS meeting_components_client_id_key
  ON meeting_components (client_id);

CREATE INDEX IF NOT EXISTS meeting_components_order_idx
  ON meeting_components (meeting_id, component_type, component_order, created_at);

-- Items that exist at most once per meeting.
CREATE UNIQUE INDEX IF NOT EXISTS meeting_components_singleton_key
  ON meeting_components (meeting_id, component_type)
  WHERE component_type IN ('stake_business', 'letters_business', 'config');

COMMIT;
