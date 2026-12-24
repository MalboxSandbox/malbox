-- Diagnostic logs plugins and guests produced per job. Never artifacts.
create table job_logs (
    id           bigint generated always as identity primary key,
    task_id      integer not null references tasks(id) on delete cascade,
    job_id       bigint not null references jobs(id) on delete cascade,
    attempt      smallint not null,              -- jobs.attempts when ingested
    plugin_name  varchar not null,
    name         text not null,                  -- capped and NUL-stripped by ingest
    format       varchar not null check (format in ('json', 'text', 'bytes')),
    size_bytes   bigint not null,                -- stored bytes, after truncation
    truncated    boolean not null,
    storage_key  text not null,
    created_on   timestamptz not null default now()
);
create index idx_job_logs_job on job_logs(job_id);
create index idx_job_logs_task on job_logs(task_id);
