import { kindCategory, kindLabel } from '#lib/indicators/kinds.ts';
import type { GlyphName } from './glyphs.ts';

/**
 * The relation catalogue of the indicator graph: every kind of link a node can
 * have, how we know it and what it is worth. A group on the graph is one entry
 * of this catalogue; its members are the things linked that way.
 */

/** How we know a link. */
export type Source = 'run' | 'file' | 'connector' | 'computed' | 'report';
/** What a link is worth, drawn as line weight. */
export type Strength = 'strong' | 'normal' | 'weak';

export const SOURCES: Record<Source, { label: string; icon: string }> = {
	run: {
		label: 'Seen in a run',
		icon: 'M22 12h-2.48a2 2 0 0 0-1.93 1.46l-2.35 8.36a.25.25 0 0 1-.48 0L9.24 2.18a.25.25 0 0 0-.48 0l-2.35 8.36A2 2 0 0 1 4.49 12H2'
	},
	file: {
		label: 'In the file',
		icon: 'M10 12.5 8 15l2 2.5 M14 12.5l2 2.5-2 2.5 M14 2v4a2 2 0 0 0 2 2h4 M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7z'
	},
	connector: {
		label: 'Connectors',
		icon: 'M12 22v-5 M9 8V2 M15 8V2 M18 8v5a4 4 0 0 1-4 4h-4a4 4 0 0 1-4-4V8Z'
	},
	computed: {
		label: 'Computed',
		icon: 'M5 15a6.5 6.5 0 0 1 7 0 6.5 6.5 0 0 0 7 0 M5 9a6.5 6.5 0 0 1 7 0 6.5 6.5 0 0 0 7 0'
	},
	// A finding names it, but which stage found it is not known here.
	report: {
		label: 'In a report',
		icon: 'M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7z M14 2v4a2 2 0 0 0 2 2h4 M10 9H8 M16 13H8 M16 17H8'
	}
};

/** The icon of the folded common-infrastructure group. */
export const COMMON_ICON =
	'M12.83 2.18a2 2 0 0 0-1.66 0L2.6 6.08a1 1 0 0 0 0 1.83l8.58 3.91a2 2 0 0 0 1.66 0l8.58-3.9a1 1 0 0 0 0-1.83z M2 12l8.58 3.91a2 2 0 0 0 1.66 0L22 12 M2 17l8.58 3.91a2 2 0 0 0 1.66 0L22 17';

export const SOURCE_ORDER: readonly Source[] = ['run', 'file', 'connector', 'computed', 'report'];

export interface Relation {
	label: string;
	source: Source;
	strength: Strength;
	/** What a member of the group is, in a few words. */
	means: string;
}

/** Every group the graph draws. */
export const RELATIONS = {
	// around an indicator
	contacted_by: {
		label: 'Contacted by',
		source: 'run',
		strength: 'normal',
		means: 'Samples that reached it in a run'
	},
	requested_by: {
		label: 'Requested by',
		source: 'run',
		strength: 'normal',
		means: 'Samples that requested it in a run'
	},
	made_by: {
		label: 'Made by',
		source: 'run',
		strength: 'normal',
		means: 'Samples that made or opened it in a run'
	},
	seen_in_runs: {
		label: 'Seen in runs of',
		source: 'run',
		strength: 'normal',
		means: 'Samples whose runs reported it'
	},
	embedded_in: {
		label: 'Embedded in',
		source: 'file',
		strength: 'weak',
		means: 'Samples that hold it but were not seen using it'
	},
	samples_with_it: {
		label: 'Samples with it',
		source: 'file',
		strength: 'normal',
		means: 'Samples whose file has it'
	},
	reported_in: {
		label: 'Reported in',
		source: 'report',
		strength: 'normal',
		means: 'Samples with a report that names it'
	},
	parent: {
		label: 'Parent',
		source: 'computed',
		strength: 'normal',
		means: 'The domain it sits under'
	},
	subdomains: {
		label: 'Subdomains',
		source: 'computed',
		strength: 'normal',
		means: 'Names seen under it'
	},
	seen_with: {
		label: 'Seen with',
		source: 'computed',
		strength: 'weak',
		means: 'Indicators reported in the same samples'
	},
	connector: {
		label: 'From connectors',
		source: 'connector',
		strength: 'normal',
		means: 'What indicator connectors relate to it'
	},
	// around a sample
	contacted_domains: {
		label: 'Contacted domains',
		source: 'run',
		strength: 'normal',
		means: 'Names it looked up'
	},
	contacted_ips: {
		label: 'Contacted IPs',
		source: 'run',
		strength: 'normal',
		means: 'Addresses it connected to'
	},
	requested_urls: {
		label: 'Requested URLs',
		source: 'run',
		strength: 'normal',
		means: 'URLs it requested'
	},
	network_traits: {
		label: 'Network traits',
		source: 'run',
		strength: 'normal',
		means: 'User agents, JA3, ports and mail addresses from its runs'
	},
	host_traces: {
		label: 'Host traces',
		source: 'run',
		strength: 'normal',
		means: 'Mutexes, registry keys, pipes, services and processes it made'
	},
	files_written: {
		label: 'Files written',
		source: 'run',
		strength: 'strong',
		means: 'Files it wrote or dropped in a run'
	},
	embedded: {
		label: 'Embedded',
		source: 'file',
		strength: 'weak',
		means: 'Domains, IPs and URLs in its strings'
	},
	signed_by: {
		label: 'Signed by',
		source: 'file',
		strength: 'strong',
		means: 'Its code-signing certificate'
	},
	build_traits: {
		label: 'Build traits',
		source: 'file',
		strength: 'normal',
		means: 'Imphash, PDB path and other traits shared by builds'
	},
	imports: {
		label: 'Imports and exports',
		source: 'file',
		strength: 'weak',
		means: 'Functions it imports or exports'
	},
	file_hashes: {
		label: 'File hashes',
		source: 'file',
		strength: 'normal',
		means: 'Hashes of it or of files it holds'
	},
	strings: {
		label: 'Strings',
		source: 'file',
		strength: 'weak',
		means: 'Strings worth a look'
	},
	family: {
		label: 'Family and actor',
		source: 'file',
		strength: 'normal',
		means: 'Families, actors and campaigns it was tied to'
	},
	wallets: {
		label: 'Wallets',
		source: 'file',
		strength: 'normal',
		means: 'Crypto wallets it holds'
	},
	other: {
		label: 'Other',
		source: 'report',
		strength: 'normal',
		means: 'Indicators of other kinds'
	},
	common: {
		label: 'Common infrastructure',
		source: 'run',
		strength: 'weak',
		means: 'Names and addresses nearly every run touches'
	}
} as const satisfies Record<string, Relation>;

export type RelationId = keyof typeof RELATIONS;

/** Kinds the graph leaves to the side panel and the report: rules and labels are not things. */
export function isGraphKind(kind: string): boolean {
	return !kind.startsWith('detection.') && kind !== 'ttp';
}

/** The glyph of an indicator of `kind`. */
export function glyphOf(kind: string): GlyphName {
	if (kind === 'network.ipv4' || kind === 'network.ipv6') return 'server';
	if (kind === 'network.url') return 'link';
	if (kind.startsWith('network.')) return 'net';
	if (kind.startsWith('host.')) return kind === 'host.file_path' ? 'page' : 'slabs';
	if (kind.startsWith('hash.') || kind === 'file.name') return 'page';
	return 'pyramid';
}

const TAGS: Record<string, string> = {
	'network.ipv4': 'IP',
	'network.ipv6': 'IP',
	'network.domain': 'Domain',
	'network.url': 'URL',
	'network.email': 'Email',
	'network.ja3': 'JA3',
	'network.user_agent': 'User agent',
	'host.registry_key': 'Registry key',
	'host.file_path': 'File path',
	'file.pe.imphash': 'Imphash',
	'file.pe.pdb_path': 'PDB path',
	'file.cert.thumbprint': 'Certificate',
	'file.cert.subject': 'Certificate'
};

/** A short tag for the kind, such as `Domain` or `Mutex`. */
export function tagOf(kind: string): string {
	if (Object.hasOwn(TAGS, kind)) return TAGS[kind];
	if (kind.startsWith('hash.')) return kind.slice(5).toUpperCase();
	const label = kindLabel(kind);
	return label.charAt(0).toUpperCase() + label.slice(1);
}

/** What a centre of `kind` calls the samples that reported it, by how they did. */
export function sampleRelation(kind: string, stage: 'dynamic' | 'static' | null): RelationId {
	if (stage === null) return 'reported_in';
	const network = kind.startsWith('network.');
	if (stage === 'static') return network ? 'embedded_in' : 'samples_with_it';
	if (kind === 'network.url') return 'requested_by';
	if (network) return 'contacted_by';
	if (kind.startsWith('host.')) return 'made_by';
	return 'seen_in_runs';
}

/** The group an indicator of `kind` joins around a sample, by the stage that found it. */
export function indicatorRelation(kind: string, stage: 'dynamic' | 'static' | null): RelationId {
	const dynamic = stage !== 'static';
	switch (kind) {
		case 'network.domain':
			return dynamic ? 'contacted_domains' : 'embedded';
		case 'network.ipv4':
		case 'network.ipv6':
			return dynamic ? 'contacted_ips' : 'embedded';
		case 'network.url':
			return dynamic ? 'requested_urls' : 'embedded';
		case 'file.cert.thumbprint':
		case 'file.cert.subject':
			return 'signed_by';
		case 'file.pe.imphash':
		case 'file.pe.pdb_path':
			return 'build_traits';
		case 'file.pe.import':
		case 'file.pe.export':
			return 'imports';
		case 'file.string':
			return 'strings';
		case 'crypto.wallet':
			return 'wallets';
		case 'host.file_path':
		case 'file.name':
			return dynamic ? 'files_written' : 'strings';
	}
	if (kind.startsWith('network.')) return dynamic ? 'network_traits' : 'embedded';
	if (kind.startsWith('host.')) return 'host_traces';
	if (kind.startsWith('hash.')) return dynamic ? 'files_written' : 'file_hashes';
	if (kind.startsWith('attribution.')) return 'family';
	return kindCategory(kind) === 'other' ? 'other' : 'strings';
}

// ---- common infrastructure ----

/** Names nearly every Windows run touches: updates, certificate checks, time, connectivity tests. */
const COMMON_DOMAINS = [
	'microsoft.com',
	'windowsupdate.com',
	'windows.com',
	'msftncsi.com',
	'msftconnecttest.com',
	'live.com',
	'bing.com',
	'office.com',
	'office.net',
	'msedge.net',
	'azureedge.net',
	'akamaiedge.net',
	'akamaitechnologies.com',
	'digicert.com',
	'verisign.com',
	'globalsign.com',
	'globalsign.net',
	'sectigo.com',
	'usertrust.com',
	'comodoca.com',
	'lencr.org',
	'letsencrypt.org',
	'gstatic.com',
	'pki.goog'
];

/** Public resolvers and the addresses every Windows host multicasts to. */
const COMMON_IPS = new Set([
	'8.8.8.8',
	'8.8.4.4',
	'1.1.1.1',
	'1.0.0.1',
	'9.9.9.9',
	'208.67.222.222',
	'224.0.0.22',
	'224.0.0.251',
	'224.0.0.252',
	'239.255.255.250',
	'255.255.255.255',
	'ff02::1:2',
	'ff02::c',
	'ff02::fb'
]);

/** Private, loopback and link-local IPv4: the sandbox's own network. */
function isLocalIpv4(ip: string): boolean {
	const p = ip.split('.').map(Number);
	if (p.length !== 4 || p.some((n) => !Number.isInteger(n))) return false;
	return (
		p[0] === 10 ||
		p[0] === 127 ||
		(p[0] === 172 && p[1] >= 16 && p[1] <= 31) ||
		(p[0] === 192 && p[1] === 168) ||
		(p[0] === 169 && p[1] === 254)
	);
}

function hostOf(url: string): string {
	try {
		return new URL(url).hostname;
	} catch {
		return '';
	}
}

/**
 * Whether an indicator is common infrastructure: folded into one greyed group,
 * never dropped.
 */
export function isCommon(kind: string, value: string): boolean {
	const v = value.trim().toLowerCase();
	if (kind === 'network.ipv4') return COMMON_IPS.has(v) || isLocalIpv4(v);
	if (kind === 'network.ipv6') return COMMON_IPS.has(v) || v === '::1' || v.startsWith('fe80:');
	const host = kind === 'network.domain' ? v : kind === 'network.url' ? hostOf(v) : '';
	return host !== '' && COMMON_DOMAINS.some((d) => host === d || host.endsWith('.' + d));
}

/** The domain one label up, or `null` at a registered name (two labels, or three under a short second-level). */
export function parentDomain(domain: string): string | null {
	const labels = domain.toLowerCase().split('.').filter(Boolean);
	if (labels.length < 3) return null;
	// co.uk, com.au and the like: keep three labels.
	if (labels.length === 3 && labels[1].length <= 3 && labels[2].length === 2) return null;
	return labels.slice(1).join('.');
}
