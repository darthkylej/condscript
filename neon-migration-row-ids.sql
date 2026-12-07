-- Per-row ids for meeting_components so several people can edit the same
-- program at once without overwriting each other.
--
-- NOT YET RUN. Review first. Safe to run more than once.
--
-- After this runs:
--   * every row has a stable client_id (the page creates it when a row is added)
--   * component_order is only a sort hint, no longer unique, so two people who
--     both add "item 4" at the same moment both keep their row
--   * one-per-meeting items (stake_business, letters_business, config) are
--     still limited to one row each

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

-- Order is a sort hint only.
ALTER TABLE meeting_components
  DROP CONSTRAINT IF EXISTS meeting_components_meeting_id_component_type_component_orde_key;

CREATE INDEX IF NOT EXISTS meeting_components_order_idx
  ON meeting_components (meeting_id, component_type, component_order, created_at);

-- Items that exist at most once per meeting.
CREATE UNIQUE INDEX IF NOT EXISTS meeting_components_singleton_key
  ON meeting_components (meeting_id, component_type)
  WHERE component_type IN ('stake_business', 'letters_business', 'config');

COMMIT;
