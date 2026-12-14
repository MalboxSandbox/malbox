-- Self-registrations waiting for an administrator. Approval moves the row into `users`;
-- approval and rejection both delete it.
create table registration_requests (
    id uuid primary key default gen_random_uuid(),
    username varchar not null unique check (username ~ '^[a-z0-9][a-z0-9._-]{1,31}$'),
    display_name varchar,
    password_hash text not null,                     -- PHC, chosen by the requester
    created_on timestamptz not null default now()
);
