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

export type IndicatorKind = (typeof INDICATOR_KINDS)[number];

export type IndicatorCategory =
	| 'network'
	| 'system'
	| 'filesystem'
	| 'hash'
	| 'symbol'
	| 'certificate'
	| 'detection'
	| 'attribution'
	| 'other';

/** Display order and labels of the indicator categories. */
export const INDICATOR_CATEGORIES: readonly { key: IndicatorCategory; label: string }[] = [
	{ key: 'network', label: 'Network' },
	{ key: 'system', label: 'Host' },
	{ key: 'filesystem', label: 'Files' },
	{ key: 'hash', label: 'Hashes' },
	{ key: 'symbol', label: 'Imports and exports' },
	{ key: 'certificate', label: 'Certificates' },
	{ key: 'detection', label: 'Detections' },
	{ key: 'attribution', label: 'Attribution' },
	{ key: 'other', label: 'Other' }
];

/**
 * Category of every typed kind. The `file.` namespace holds static properties
 * of the sample (paths, hashes, symbols, certificates, strings), so a prefix
 * cannot place a kind; only names and paths belong under files.
 */
const KIND_CATEGORIES: Record<IndicatorKind, IndicatorCategory> = {
	'hash.md5': 'hash',
	'hash.sha1': 'hash',
	'hash.sha256': 'hash',
	'hash.sha512': 'hash',
	'hash.ssdeep': 'hash',
	'hash.tlsh': 'hash',
	'network.ipv4': 'network',
	'network.ipv6': 'network',
	'network.domain': 'network',
	'network.url': 'network',
	'network.email': 'network',
	'network.port': 'network',
	'network.user_agent': 'network',
	'network.ja3': 'network',
	'host.mutex': 'system',
	'host.registry_key': 'system',
	'host.file_path': 'filesystem',
	'host.process_name': 'system',
	'host.command_line': 'system',
	'host.service_name': 'system',
	'host.pipe_name': 'system',
	'file.name': 'filesystem',
	'file.pe.imphash': 'hash',
	'file.pe.pdb_path': 'filesystem',
	'file.pe.export': 'symbol',
	'file.pe.import': 'symbol',
	'file.cert.thumbprint': 'certificate',
	'file.cert.subject': 'certificate',
	'file.string': 'other',
	'detection.yara_rule': 'detection',
	'detection.av_label': 'detection',
	'detection.signature': 'detection',
	'attribution.family': 'attribution',
	'attribution.actor': 'attribution',
	'attribution.campaign': 'attribution',
	'crypto.wallet': 'other'
};

/** Category of a kind; `custom.<name>` and unknown kinds are `other`. */
export function kindCategory(kind: string): IndicatorCategory {
	return Object.hasOwn(KIND_CATEGORIES, kind) ? KIND_CATEGORIES[kind as IndicatorKind] : 'other';
}

/** Human label: the part after the first `.`, with remaining dots and underscores as spaces. */
export function kindLabel(kind: string): string {
	const dot = kind.indexOf('.');
	const rest = dot === -1 ? kind : kind.slice(dot + 1);
	return rest.replace(/[._]/g, ' ');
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
