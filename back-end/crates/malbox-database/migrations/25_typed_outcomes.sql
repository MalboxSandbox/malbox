-- Why a job failed, was skipped or was canceled, and why an artifact was
-- dropped, as fixed codes; error_message keeps the detail.
create type job_error_code as enum (
    'plugin_error', 'configuration', 'invalid_input', 'unsupported_input',
    'tool_failed', 'tool_timeout', 'resource_limit', 'unavailable',
    'timeout', 'plugin_crashed', 'plugin_not_ready', 'plugin_missing',
    'plugin_incompatible', 'protocol_violation', 'invalid_report',
    'params_changed', 'no_machine', 'no_profile', 'snapshot_invalid',
    'machine_lost', 'launch_failed', 'interrupted', 'internal'
);
create type job_skip_reason as enum (
    'dropped_by_plugin', 'members_detonated', 'detonation_budget',
    'not_enough_time', 'task_incomplete', 'no_indicators'
);
create type cancel_cause as enum (
    'user', 'task_canceled', 'parent_canceled', 'task_deadline', 'artifact_deadline'
);
create type artifact_drop_reason as enum (
    'too_large', 'max_depth', 'max_artifacts', 'max_total_bytes', 'discarded'
);

alter table task_artifacts
    alter column drop_reason type artifact_drop_reason using drop_reason::artifact_drop_reason,
    alter column canceled_by type cancel_cause using canceled_by::cancel_cause;

alter table jobs
    add column error_code job_error_code,
    add column skip_reason job_skip_reason,
    add column canceled_by cancel_cause,
    add column gaps jsonb not null default '[]',    -- what the run is missing: [JobGap]
    add column detonation_end jsonb;                -- how the observation ended: DetonationEnd

-- Older rows only have a message; anything not recognised keeps the most
-- general code of its class.
update jobs set error_code = (case
        when error_message like 'launch failed:%' then 'launch_failed'
        when error_message like 'invalid report:%' then 'invalid_report'
        when error_message like 'no machine%' then 'no_machine'
        when error_message like 'no detonation profile%' then 'no_profile'
        when error_message = 'interrupted by daemon restart' then 'interrupted'
        when error_message like '%crashed during task%' then 'plugin_crashed'
        when error_class = 'timeout' then 'timeout'
        when error_class = 'machine_lost' then 'machine_lost'
        when error_class = 'nonrecoverable' then 'plugin_error'
        else 'internal' end)::job_error_code
where error_class is not null;

update jobs set skip_reason = (case
        when error_message = 'detonation budget reached' then 'detonation_budget'
        when error_message like 'not enough task time left%' then 'not_enough_time'
        when error_message = 'archive members are detonated instead' then 'members_detonated'
        when error_message = 'skipped: task did not complete' then 'task_incomplete'
        when error_message = 'skipped: no matching indicators' then 'no_indicators'
        else 'dropped_by_plugin' end)::job_skip_reason
where state = 'skipped';

update jobs j set canceled_by = coalesce(a.canceled_by, 'user')
from task_artifacts a where a.id = j.artifact_id and j.state = 'canceled';

alter table jobs drop column error_class;
drop type job_error_class;

-- A failed job leaves its results missing. Task connectors do not count.
update tasks t set partial = true
where not partial and exists (
    select 1 from jobs j where j.task_id = t.id and j.state = 'failed' and j.stage <> 'final');
