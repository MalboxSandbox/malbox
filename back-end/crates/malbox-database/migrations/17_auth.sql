create type task_visibility as enum ('private', 'instance');

create table users (
    id uuid primary key default gen_random_uuid(),
    username varchar not null unique check (username ~ '^[a-z0-9][a-z0-9._-]{1,31}$'),
    display_name varchar,
    password_hash text,                              -- PHC; null = no local password
    password_change_required boolean not null default false,
    disabled_at timestamptz,
    created_on timestamptz not null default now(),
    updated_at timestamptz
);
select trigger_updated_on('users');

create table user_roles (                            -- role is text, not an enum: custom roles later
    user_id uuid not null references users(id) on delete cascade,
    role varchar not null,
    primary key (user_id, role)
);

create table sessions (
    id uuid primary key default gen_random_uuid(),
    user_id uuid not null references users(id) on delete cascade,
    token_hash bytea not null unique,
    created_on timestamptz not null default now(),
    last_seen_on timestamptz not null default now(),
    expires_on timestamptz not null,                 -- absolute expiry
    user_agent text
);
create index idx_sessions_user on sessions(user_id);

create table api_keys (
    id uuid primary key default gen_random_uuid(),
    user_id uuid not null references users(id) on delete cascade,
    name varchar not null,
    token_hash bytea not null unique,
    token_prefix varchar not null,
    permissions varchar[],                           -- null = every permission of the owner
    created_on timestamptz not null default now(),
    expires_on timestamptz,
    last_used_on timestamptz,
    unique (user_id, name)
);

create table audit_events (
    id bigint generated always as identity primary key,
    occurred_on timestamptz not null default now(),
    actor_id uuid references users(id),
    actor varchar,                                   -- username at the time
    credential varchar not null,                     -- 'session' | 'api_key' | 'none' | 'system'
    action varchar not null,
    target varchar,
    detail jsonb not null default '{}'
);
-- text_pattern_ops lets `action like 'prefix%'` use the index under any collation.
create index idx_audit_events_action on audit_events(action text_pattern_ops, id desc);
create index idx_audit_events_actor on audit_events(actor, id desc);

-- tasks: `owner` stays as the immutable username label (search field, filters, DTOs);
-- `owner_id` is the authority for access checks. Pre-auth rows become unowned and instance-visible.
alter table tasks add column owner_id uuid references users(id),
                  add column visibility task_visibility not null default 'instance';
alter table tasks alter column visibility drop default;
alter table tasks add constraint tasks_private_has_owner check (owner_id is not null or visibility = 'instance');
create index idx_tasks_owner on tasks(owner_id);

-- recipes: same split. Pre-auth recipes have no owner, so share them rather than orphan them.
alter table recipes add column author_id uuid references users(id);
update recipes set scope = 'shared';

-- OpenSearch audience tokens of a task; the SQL twin of Viewer::audience.
create function task_acl(vis task_visibility, owner uuid) returns text[] language sql immutable as $$
    select case when vis = 'instance' then array['instance'] else array['u:' || owner::text] end
$$;

-- A visibility/owner change must re-render the task, its results and its samples.
create or replace function search_on_tasks() returns trigger language plpgsql as $$
begin
    if tg_op = 'DELETE' then perform search_enqueue('task', old.id, 'delete'); return null; end if;
    perform search_enqueue('task', new.id, 'upsert');
    if tg_op = 'UPDATE' and (old.visibility is distinct from new.visibility
                             or old.owner_id is distinct from new.owner_id) then
        perform search_enqueue('result', pr.id, 'upsert') from plugin_reports pr where pr.task_id = new.id;
        perform search_enqueue('sample', ta.sample_id, 'upsert')
            from task_artifacts ta where ta.task_id = new.id and ta.sample_id is not null;
    end if;
    return null;
end $$;
drop trigger search_tasks on tasks;
create trigger search_tasks after insert or delete or update of
    status, target, platform, owner, owner_id, visibility, tags, completed_on, verdict_classification,
    verdict_score, sample_id, partial, error_count, artifact_count
    on tasks for each row execute function search_on_tasks();
