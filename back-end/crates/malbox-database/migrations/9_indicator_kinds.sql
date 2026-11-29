-- Rewrite legacy free-form indicator kinds to the typed dotted ontology
-- (report schema v2). Only exact v2 wire names and valid `custom.<name>`
-- kinds pass through; anything else becomes `custom.<sanitized>`, so every
-- stored kind parses as an `IndicatorKind`.
update plugin_reports set indicators = (
  select coalesce(jsonb_agg(jsonb_set(x, '{kind}', to_jsonb(case x->>'kind'
    when 'sha256' then 'hash.sha256' when 'sha1' then 'hash.sha1' when 'md5' then 'hash.md5'
    when 'sha512' then 'hash.sha512' when 'ssdeep' then 'hash.ssdeep'
    when 'ipv4' then 'network.ipv4' when 'ip' then 'network.ipv4' when 'ipv6' then 'network.ipv6'
    when 'domain' then 'network.domain' when 'url' then 'network.url' when 'email' then 'network.email'
    when 'mutex' then 'host.mutex' when 'registry' then 'host.registry_key'
    when 'filepath' then 'host.file_path' when 'filename' then 'file.name'
    when 'yara_rule' then 'detection.yara_rule'
    else case
      when x->>'kind' in (
        'hash.md5', 'hash.sha1', 'hash.sha256', 'hash.sha512', 'hash.ssdeep', 'hash.tlsh',
        'network.ipv4', 'network.ipv6', 'network.domain', 'network.url', 'network.email',
        'network.port', 'network.user_agent', 'network.ja3',
        'host.mutex', 'host.registry_key', 'host.file_path', 'host.process_name',
        'host.command_line', 'host.service_name', 'host.pipe_name',
        'file.name', 'file.pe.imphash', 'file.pe.pdb_path', 'file.pe.export', 'file.pe.import',
        'file.cert.thumbprint', 'file.cert.subject', 'file.string',
        'detection.yara_rule', 'detection.av_label', 'detection.signature',
        'attribution.family', 'attribution.actor', 'attribution.campaign',
        'crypto.wallet')
        then x->>'kind'
      when x->>'kind' ~ '^custom\.[a-z0-9_]+(\.[a-z0-9_]+)*$' and octet_length(x->>'kind') <= 71
        then x->>'kind'
      else 'custom.' || coalesce(
        nullif(left(regexp_replace(lower(x->>'kind'), '[^a-z0-9_]', '_', 'g'), 64), ''),
        'unknown')
    end
  end))), '[]'::jsonb)
  from jsonb_array_elements(indicators) x)
where indicators <> '[]'::jsonb;
