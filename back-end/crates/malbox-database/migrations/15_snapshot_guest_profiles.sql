-- Guest profile instance (names, paths, ports, account) a snapshot was provisioned with.
alter table machine_snapshots add column guest_profile jsonb;
