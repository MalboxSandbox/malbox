-- How each artifact's type was identified (malbox-identify `IdentifyTrace`:
-- generation, deciding stage, detail and per-stage steps). NULL for rows
-- created before identification traces were recorded.
alter table task_artifacts add column identification jsonb;
