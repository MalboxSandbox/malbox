-- Search: hash lookup indexes, the search outbox fed by triggers, the
-- PostgreSQL search backend's indicator table, and full-text indexes.

-- hash lookups (GET /v1/samples?sha256= currently cannot use the composite index)
create index idx_samples_sha256 on samples (sha256);
create index idx_samples_sha1 on samples (sha1);
create index idx_samples_md5 on samples (md5);
create index idx_samples_sha512 on samples (sha512);

create type search_entity as enum ('sample', 'task', 'result');
create type search_op as enum ('upsert', 'delete');

create table search_outbox (
    id bigint generated always as identity primary key,
    entity search_entity not null,
    entity_id bigint not null,
    op search_op not null,
    created_on timestamptz not null default now()
);

create table search_state (
    id smallint primary key default 1 check (id = 1),
    backend text not null,
    mapping_version integer not null,
    needs_reset boolean not null default true,
    -- Whether the active backend stores sample/task documents (OpenSearch).
    -- PostgreSQL queries those tables directly and only needs result updates.
    index_documents boolean not null default false,
    reindex_target_outbox_id bigint,
    reindex_requested_at timestamptz,
    reindex_completed_at timestamptz
);

create table search_indicators (
    report_id integer not null references plugin_reports (id) on delete cascade,
    sample_id bigint references samples (id) on delete cascade,
    task_id integer not null references tasks (id) on delete cascade,
    kind text not null,
    value text not null
);
-- values can exceed the btree row limit (~2.7 KB), so equality goes through md5(value);
-- queries pair `md5(i.value) = md5($v)` with `i.value = $v`.
create index idx_search_indicators_kind_value on search_indicators (kind, md5(value));
create index idx_search_indicators_value on search_indicators (md5(value));
create index idx_search_indicators_report on search_indicators (report_id);
create index idx_search_indicators_sample on search_indicators (sample_id);

create index idx_plugin_reports_summary_fts on plugin_reports using gin (to_tsvector('simple', coalesce(summary, '')));
create index idx_samples_magic_fts on samples using gin (to_tsvector('simple', file_type));
create index idx_plugin_reports_created on plugin_reports (created_on);
create index idx_samples_created on samples (created_at);
-- tasks.created_on is `timestamp` (UTC wall time); search filters and sorts on
-- the UTC timestamptz expression, so index that (timezone(text, timestamp) is immutable).
create index idx_tasks_created on tasks ((created_on AT TIME ZONE 'UTC'));

-- pg_trgm is optional (Fedora/RHEL ship it in a separate contrib package):
-- wildcard/regex queries work without it, just without index support.
do $$
begin
    create extension if not exists pg_trgm;
    create index idx_search_indicators_value_trgm on search_indicators using gin (value gin_trgm_ops);
    create index idx_tasks_target_trgm on tasks using gin (target gin_trgm_ops);
exception when others then
    raise notice 'pg_trgm unavailable; wildcard search runs without trigram indexes';
end $$;

-- Sample and task updates are queued only for backends that store documents;
-- switching backend runs a full reindex, so nothing skipped here is lost.
create function search_enqueue(e search_entity, eid bigint, o search_op) returns void
language plpgsql as $$
begin
    if e = 'result' or exists (select 1 from search_state where id = 1 and index_documents) then
        insert into search_outbox (entity, entity_id, op) values (e, eid, o);
    end if;
end $$;

create function search_on_samples() returns trigger language plpgsql as $$
begin
    if tg_op = 'DELETE' then perform search_enqueue('sample', old.id, 'delete');
    else perform search_enqueue('sample', new.id, 'upsert'); end if;
    return null;
end $$;
create trigger search_samples after insert or update or delete on samples
    for each row execute function search_on_samples();

create function search_on_tasks() returns trigger language plpgsql as $$
begin
    if tg_op = 'DELETE' then perform search_enqueue('task', old.id, 'delete');
    else perform search_enqueue('task', new.id, 'upsert'); end if;
    return null;
end $$;
create trigger search_tasks after insert or delete or update of
    status, target, platform, owner, tags, completed_on, verdict_classification, verdict_score,
    sample_id, partial, error_count, artifact_count
    on tasks for each row execute function search_on_tasks();

create function search_on_plugin_reports() returns trigger language plpgsql as $$
declare sid bigint;
begin
    if tg_op = 'DELETE' then
        perform search_enqueue('result', old.id, 'delete');
        select sample_id into sid from task_artifacts where id = old.artifact_id;
    else
        perform search_enqueue('result', new.id, 'upsert');
        select sample_id into sid from task_artifacts where id = new.artifact_id;
    end if;
    if sid is not null then perform search_enqueue('sample', sid, 'upsert'); end if;
    return null;
end $$;
create trigger search_plugin_reports after insert or update or delete on plugin_reports
    for each row execute function search_on_plugin_reports();

-- covers deletes too (task cascades), and both samples when sample_id changes.
create function search_on_task_artifacts() returns trigger language plpgsql as $$
begin
    if tg_op in ('INSERT', 'UPDATE') then
        if new.sample_id is not null then
            perform search_enqueue('sample', new.sample_id, 'upsert');
        end if;
    end if;
    if tg_op in ('UPDATE', 'DELETE') then
        if old.sample_id is not null
           and (tg_op = 'DELETE' or old.sample_id is distinct from new.sample_id) then
            perform search_enqueue('sample', old.sample_id, 'upsert');
        end if;
    end if;
    return null;
end $$;
create trigger search_task_artifacts after insert or update of sample_id, artifact_type or delete
    on task_artifacts for each row execute function search_on_task_artifacts();

create function search_on_sample_verdicts() returns trigger language plpgsql as $$
begin
    perform search_enqueue('sample', new.sample_id, 'upsert');
    return null;
end $$;
create trigger search_sample_verdicts after insert or update on sample_verdicts
    for each row execute function search_on_sample_verdicts();

-- existing rows become visible on first start: the daemon's startup check (C7) sees no
-- search_state row and requests a full reindex.
