-- Index of the tasks.params artifact_rules entry that decided the artifact; NULL when no rule matched.
alter table task_artifacts add column artifact_rule smallint;
-- The emitting plugin's own analyze flag for this edge, before artifact rules.
alter table artifact_edges add column plugin_analyze boolean not null default false;
-- Lossy backfill: the flag of each existing edge was never stored, so take
-- the child's analyze_requested, which any of its edges may have set. A cache
-- replay of an old job can then treat an edge as plugin-requested that was not.
update artifact_edges e set plugin_analyze = c.analyze_requested
from task_artifacts c where c.id = e.child_artifact_id;

-- `detonate_children` and `detonation.pick` became artifact rules: `pick` is a
-- `submission` rule for its globs plus a final `never` rule, `none` a final
-- `never` rule and `all` a final `profile` rule.
update tasks
set params = ((params #- '{detonation,pick}') - 'detonate_children')
    || jsonb_build_object('artifact_rules',
        coalesce(params -> 'artifact_rules', '[]'::jsonb)
        || case when jsonb_typeof(params #> '{detonation,pick}') = 'array'
                then case when jsonb_array_length(params #> '{detonation,pick}') > 0
                          then jsonb_build_array(
                                   jsonb_build_object(
                                       'match', jsonb_build_object('name', params #> '{detonation,pick}'),
                                       'detonate', 'submission'),
                                   '{"match": {}, "detonate": "never"}'::jsonb)
                          else '[]'::jsonb end
                else '[]'::jsonb end
        || case params ->> 'detonate_children'
                when 'none' then '[{"match": {}, "detonate": "never"}]'::jsonb
                when 'all' then '[{"match": {}, "detonate": "profile"}]'::jsonb
                else '[]'::jsonb end)
where params ? 'detonate_children' or params #> '{detonation}' ? 'pick';

update tasks set params = params - 'artifact_rules' where params -> 'artifact_rules' = '[]'::jsonb;
