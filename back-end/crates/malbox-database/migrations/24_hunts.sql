create type hunt_scope as enum ('personal', 'shared');
create type hunt_live as enum ('off', 'on', 'muted');       -- muted: matches stored, no alerts
create type hunt_run_status as enum ('queued', 'running', 'completed', 'failed', 'canceled');
create type hunt_skip_reason as enum ('too_large', 'missing', 'timeout', 'failed');
create type alert_state as enum ('new', 'acknowledged', 'dismissed');

create table hunts (
    id bigint generated always as identity primary key,
    name varchar not null,
    description text,
    owner_id uuid not null references users(id),
    scope hunt_scope not null,
    live hunt_live not null default 'off',
    live_reason varchar check (live_reason in ('alert_limit', 'scan_failures', 'invalid_rules')),
    created_on timestamptz not null default now(),
    updated_at timestamptz
);
select trigger_updated_on('hunts');
create index idx_hunts_owner on hunts(owner_id);

create table hunt_versions (                    -- never updated; the current one has the highest number
    id bigint generated always as identity primary key,
    hunt_id bigint not null references hunts(id) on delete cascade,
    number integer not null,
    source text not null,
    rules varchar[] not null,                   -- names of the non-private rules
    created_by uuid not null references users(id),
    created_on timestamptz not null default now(),
    unique (hunt_id, number)
);

create table hunt_runs (
    id bigint generated always as identity primary key,
    hunt_id bigint not null references hunts(id) on delete cascade,
    version_id bigint not null references hunt_versions(id) on delete cascade,
    started_by uuid not null references users(id),
    all_tasks boolean not null,                 -- the starter held task:all
    filter jsonb not null,
    upto_artifact_id bigint not null,           -- newest artifact when the run was created
    status hunt_run_status not null default 'queued',
    cursor_sha256 varchar,                      -- last file settled; a restart resumes after it
    files_total bigint,
    bytes_total bigint,
    files_scanned bigint not null default 0,
    bytes_scanned bigint not null default 0,
    files_skipped bigint not null default 0,
    matches bigint not null default 0,
    truncated boolean not null default false,   -- stopped at max_matches_per_run
    error text,
    created_on timestamptz not null default now(),
    started_on timestamptz,
    completed_on timestamptz
);
create index idx_hunt_runs_hunt on hunt_runs(hunt_id, id desc);
create index idx_hunt_runs_active on hunt_runs(id) where status in ('queued', 'running');

create table hunt_matches (
    id bigint generated always as identity primary key,
    hunt_id bigint not null references hunts(id) on delete cascade,
    version_id bigint not null references hunt_versions(id) on delete cascade,
    run_id bigint references hunt_runs(id) on delete set null,   -- run that found it first; null = livehunt
    sha256 varchar not null,
    rule varchar not null,
    tags varchar[] not null,
    strings jsonb not null,
    matched_on timestamptz not null default now(),
    unique (version_id, sha256, rule)
);
create index idx_hunt_matches_hunt on hunt_matches(hunt_id, id desc);

create table hunt_skips (
    id bigint generated always as identity primary key,
    hunt_id bigint not null references hunts(id) on delete cascade,
    version_id bigint not null references hunt_versions(id) on delete cascade,
    run_id bigint references hunt_runs(id) on delete cascade,    -- null = livehunt
    sha256 varchar not null,
    reason hunt_skip_reason not null,
    detail text,
    skipped_on timestamptz not null default now(),
    unique nulls not distinct (version_id, run_id, sha256)
);
create index idx_hunt_skips_hunt on hunt_skips(hunt_id, id desc);

create table alerts (                           -- one per hunt and file, for the hunt's owner
    id bigint generated always as identity primary key,
    user_id uuid not null references users(id) on delete cascade,
    hunt_id bigint not null references hunts(id) on delete cascade,
    version_id bigint not null references hunt_versions(id) on delete cascade,
    sha256 varchar not null,
    rules varchar[] not null,
    state alert_state not null default 'new',
    created_on timestamptz not null default now(),
    updated_at timestamptz,
    unique (hunt_id, sha256)
);
select trigger_updated_on('alerts');
create index idx_alerts_user on alerts(user_id, id desc);

-- Artifacts whose blob was just stored, waiting for the livehunts. A queue, not an id cursor:
-- ids commit out of order, and a refused blob can be attached to an old row.
create table hunt_live_queue (
    artifact_id bigint primary key references task_artifacts(id) on delete cascade
);
create function hunt_on_artifact_stored() returns trigger language plpgsql as $$
begin
    if exists (select 1 from hunts where live <> 'off') then
        insert into hunt_live_queue (artifact_id) values (new.id) on conflict do nothing;
    end if;
    return null;
end $$;
create trigger hunt_artifact_inserted after insert on task_artifacts
    for each row when (new.storage_path is not null) execute function hunt_on_artifact_stored();
create trigger hunt_artifact_attached after update of storage_path on task_artifacts
    for each row when (old.storage_path is null and new.storage_path is not null)
    execute function hunt_on_artifact_stored();

create index idx_task_artifacts_sha256 on task_artifacts(sha256);
