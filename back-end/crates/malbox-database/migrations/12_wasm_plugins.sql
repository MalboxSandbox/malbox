-- State a deferred job passes to its next run.
alter table jobs add column continuation text;

-- Per-plugin key/value store of WASM plugins.
create table plugin_kv (
    plugin     text not null,
    key        text not null,
    value      bytea not null,
    expires_on timestamptz,
    primary key (plugin, key)
);

-- Fixed rate-limit windows of WASM plugins, one per (plugin, window length).
create table plugin_rate_windows (
    plugin       text not null,
    window_secs  integer not null,
    window_start timestamptz not null,
    used         integer not null,
    primary key (plugin, window_secs)
);
