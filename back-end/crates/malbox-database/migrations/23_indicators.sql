-- Indicators as first-class rows: where they were seen, what each indicator
-- connector answered about them (kept until stale, with a change history),
-- relations between them, manual lookups and the queue of lookups outside tasks.

create type indicator_answer as enum ('found', 'not_found', 'failed');

-- Key of an indicator value. Values can exceed the btree row limit, so the
-- unique index and lookups go through this digest; queries pair
-- `indicator_key(value) = indicator_key($v)` with `value = $v`. SHA-256, not
-- md5: two values with one md5 would make the second unstorable. The
-- database encoding is UTF-8, so `convert_to` is the identity and the function
-- is immutable.
create function indicator_key(value text) returns bytea
    language sql immutable strict parallel safe
    as $$ select sha256(convert_to(value, 'UTF8')) $$;

create table indicators (
    id bigint generated always as identity primary key,
    kind text not null,
    value text not null,                       -- IndicatorKind::canonical_value
    classification classification,             -- worst of the found answers
    score smallint check (score is null or (score between 0 and 100)), -- highest of the found answers
    created_on timestamptz not null default now()
);
create unique index idx_indicators_kind_value on indicators (kind, indicator_key(value));

create table indicator_sightings (
    indicator_id bigint not null references indicators(id) on delete cascade,
    report_id integer not null references plugin_reports(id) on delete cascade,
    task_id integer not null references tasks(id) on delete cascade,
    sample_id bigint references samples(id) on delete cascade,
    seen_on timestamptz not null,
    primary key (indicator_id, report_id)
);
create index idx_indicator_sightings_report on indicator_sightings(report_id);
create index idx_indicator_sightings_task on indicator_sightings(task_id);

create table indicator_enrichments (
    indicator_id bigint not null references indicators(id) on delete cascade,
    connector text not null,
    connector_version text not null,
    answer indicator_answer not null,
    enrichment jsonb,                          -- found only: report::Enrichment
    classification classification,
    score smallint check (score is null or (score between 0 and 100)),
    error text,                                -- last failure; null after a successful answer
    fetched_on timestamptz not null,           -- time of the stored answer
    refresh_after timestamptz not null,
    primary key (indicator_id, connector)
);
create index idx_indicator_enrichments_connector on indicator_enrichments(connector);

create table indicator_enrichment_history (
    id bigint generated always as identity primary key,
    indicator_id bigint not null references indicators(id) on delete cascade,
    connector text not null,
    connector_version text not null,
    answer indicator_answer not null,          -- found | not_found
    enrichment jsonb,
    classification classification,
    score smallint,
    fetched_on timestamptz not null
);
create index idx_indicator_history on indicator_enrichment_history(indicator_id, connector, id desc);

create table indicator_relations (
    indicator_id bigint not null references indicators(id) on delete cascade,
    related_id bigint not null references indicators(id) on delete cascade,
    connector text not null,
    context text,
    primary key (indicator_id, related_id, connector)
);
create index idx_indicator_relations_related on indicator_relations(related_id);

create table indicator_lookups (
    indicator_id bigint not null references indicators(id) on delete cascade,
    user_id uuid not null references users(id) on delete cascade,
    created_on timestamptz not null default now(),
    primary key (indicator_id, user_id)
);
create index idx_indicator_lookups_user on indicator_lookups(user_id);

create table indicator_enrichment_queue (
    id bigint generated always as identity primary key,
    indicator_id bigint not null references indicators(id) on delete cascade,
    connector text not null,
    force boolean not null,
    attempts smallint not null default 0,
    not_before timestamptz not null default now(),   -- also the claim lease
    -- Bumped by every request and claim: a worker settles only the row it
    -- claimed, never a request that arrived while it ran.
    generation bigint not null default 0,
    requested_by uuid references users(id) on delete set null,
    created_on timestamptz not null default now(),
    unique (indicator_id, connector)
);
create index idx_indicator_queue_ready on indicator_enrichment_queue (not_before, id);

-- Cursor of the one-off backfill of sightings from the reports stored before
-- this migration.
create table indicator_backfill (
    id smallint primary key default 1 check (id = 1),
    next_report_id integer not null,
    last_report_id integer not null
);
insert into indicator_backfill values (1, 1, coalesce((select max(id) from plugin_reports), 0));

-- Search: indicator documents, queued only for backends that store documents.
create function search_on_indicators() returns trigger language plpgsql as $$
begin
    if tg_op = 'DELETE' then perform search_enqueue('indicator', old.id, 'delete');
    else perform search_enqueue('indicator', new.id, 'upsert'); end if;
    return null;
end $$;
create trigger search_indicators_entity after insert or delete or update of classification, score
    on indicators for each row execute function search_on_indicators();

-- A cascade from a deleted indicator queues nothing: its own trigger queued the delete.
create function search_on_indicator_children() returns trigger language plpgsql as $$
begin
    if tg_op in ('UPDATE', 'DELETE') and exists (select 1 from indicators where id = old.indicator_id) then
        perform search_enqueue('indicator', old.indicator_id, 'upsert');
    end if;
    if tg_op in ('INSERT', 'UPDATE') then
        perform search_enqueue('indicator', new.indicator_id, 'upsert');
    end if;
    return null;
end $$;
create trigger search_indicator_sightings after insert or delete
    on indicator_sightings for each row execute function search_on_indicator_children();
create trigger search_indicator_enrichments after insert or update or delete
    on indicator_enrichments for each row execute function search_on_indicator_children();

-- A visibility/owner change must also re-render the indicators seen in the task.
create or replace function search_on_tasks() returns trigger language plpgsql as $$
begin
    if tg_op = 'DELETE' then perform search_enqueue('task', old.id, 'delete'); return null; end if;
    perform search_enqueue('task', new.id, 'upsert');
    if tg_op = 'UPDATE' and (old.visibility is distinct from new.visibility
                             or old.owner_id is distinct from new.owner_id) then
        perform search_enqueue('result', pr.id, 'upsert') from plugin_reports pr where pr.task_id = new.id;
        perform search_enqueue('sample', ta.sample_id, 'upsert')
            from task_artifacts ta where ta.task_id = new.id and ta.sample_id is not null;
        perform search_enqueue('indicator', s.indicator_id, 'upsert')
            from indicator_sightings s where s.task_id = new.id;
    end if;
    return null;
end $$;
