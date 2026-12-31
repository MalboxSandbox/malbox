-- A machine that would fit but is out of service is not a missing machine.
alter type job_error_code add value 'machine_unavailable' before 'no_profile';
