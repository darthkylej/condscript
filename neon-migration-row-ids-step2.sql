-- Per-row ids for meeting_components, STEP 2 of 2.
-- Run ONLY after the worker from this change is deployed: the older worker needs the
-- unique position rule, the new one does not. Position becomes a sort hint, so two
-- people adding "item 4" at the same moment both keep their row.

ALTER TABLE meeting_components
  DROP CONSTRAINT IF EXISTS meeting_components_meeting_id_component_type_component_orde_key;
