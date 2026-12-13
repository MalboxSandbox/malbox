-- `detonation.dll_function` became the `function` parameter of the `dll`
-- detonation package: move it into `package_params` in stored submission params
-- and in planned detonation requests.

update tasks
set params = jsonb_set(
        params, '{detonation,package_params}',
        coalesce(params #> '{detonation,package_params}', '{}'::jsonb)
            || jsonb_build_object('function', params #> '{detonation,dll_function}'))
where jsonb_typeof(params #> '{detonation,dll_function}') = 'string';

update tasks set params = params #- '{detonation,dll_function}'
where params #> '{detonation}' ? 'dll_function';

update jobs
set detonation = detonation
        || jsonb_build_object('package_params', jsonb_build_object('function', detonation -> 'dll_function'))
where jsonb_typeof(detonation -> 'dll_function') = 'string';

update jobs set detonation = detonation - 'dll_function' where detonation ? 'dll_function';
