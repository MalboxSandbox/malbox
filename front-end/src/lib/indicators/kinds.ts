/** Typed indicator kinds (ontology v1), in the same order as the plugin SDKs. */
export const INDICATOR_KINDS = [
	'hash.md5',
	'hash.sha1',
	'hash.sha256',
	'hash.sha512',
	'hash.ssdeep',
	'hash.tlsh',
	'network.ipv4',
	'network.ipv6',
	'network.domain',
	'network.url',
	'network.email',
	'network.port',
	'network.user_agent',
	'network.ja3',
	'host.mutex',
	'host.registry_key',
	'host.file_path',
	'host.process_name',
	'host.command_line',
	'host.service_name',
	'host.pipe_name',
	'file.name',
	'file.pe.imphash',
	'file.pe.pdb_path',
	'file.pe.export',
	'file.pe.import',
	'file.cert.thumbprint',
	'file.cert.subject',
	'file.string',
	'detection.yara_rule',
	'detection.av_label',
	'detection.signature',
	'attribution.family',
	'attribution.actor',
	'attribution.campaign',
	'crypto.wallet'
] as const;

export type IndicatorCategory =
	| 'network'
	| 'hash'
	| 'filesystem'
	| 'system'
	| 'detection'
	| 'attribution'
	| 'other';

export function kindCategory(kind: string): IndicatorCategory {
	if (kind.startsWith('hash.')) return 'hash';
	if (kind.startsWith('network.')) return 'network';
	if (kind.startsWith('file.') || kind === 'host.file_path') return 'filesystem';
	if (kind.startsWith('host.')) return 'system';
	if (kind.startsWith('detection.')) return 'detection';
	if (kind.startsWith('attribution.')) return 'attribution';
	return 'other';
}

/** Human label: the part after the first `.`, with remaining dots as spaces. */
export function kindLabel(kind: string): string {
	const dot = kind.indexOf('.');
	const rest = dot === -1 ? kind : kind.slice(dot + 1);
	return rest.replace(/\./g, ' ');
}

/** Pre-ontology kind names persisted in user settings, mapped to typed kinds. */
export const LEGACY_KIND_MAP: Record<string, string[]> = {
	ip: ['network.ipv4', 'network.ipv6'],
	ipv4: ['network.ipv4'],
	ipv6: ['network.ipv6'],
	domain: ['network.domain'],
	url: ['network.url'],
	email: ['network.email'],
	sha256: ['hash.sha256'],
	sha1: ['hash.sha1'],
	md5: ['hash.md5'],
	sha512: ['hash.sha512'],
	filename: ['file.name']
};

export function migrateKindList(list: string[]): string[] {
	const out: string[] = [];
	for (const entry of list) {
		const mapped = Object.hasOwn(LEGACY_KIND_MAP, entry) ? LEGACY_KIND_MAP[entry] : [entry];
		for (const kind of mapped) {
			if (!out.includes(kind)) out.push(kind);
		}
	}
	return out;
}
