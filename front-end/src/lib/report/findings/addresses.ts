import type { Indicator } from '#lib/api/types.ts';
import { kindCategory } from '#lib/indicators/kinds.ts';
import { relatedSamplesHref } from '#lib/search/query.ts';
import { ICONS } from './icons.ts';
import { defang, unique, type Details, type FindingItem, type FindingSet } from './item.ts';

/**
 * Network of a file nobody ran: the addresses static analysis found in it,
 * by how they were found. A configuration a plugin decoded says more than a
 * string that was hidden, and that says more than one in plain sight.
 */

type How = 'config' | 'decoded' | 'memory' | 'plain' | 'other';

const HOW_LABELS: Record<How, string> = {
	config: 'Configuration',
	decoded: 'Decoded',
	memory: 'Memory',
	plain: 'Plain text',
	other: 'Reported'
};
const ORDER: How[] = ['config', 'decoded', 'memory', 'other', 'plain'];

/** One plugin's word on where a value is. */
export interface AddressSource {
	indicator: Indicator;
	/** The report's `pluginKey` and the plugin's name. */
	report: string;
	by: string;
	/** The section of that report listing the file's strings with their offsets. */
	strings: string | null;
}

interface Place {
	how: How;
	/** Where in the file or in memory; null when the plugin did not say. */
	offset: string | null;
	/** How it was hidden or used, in words. */
	detail: string | null;
	usage: string | null;
	source: AddressSource;
}

const USAGES: Record<string, string> = {
	c2: 'Command and control',
	upload: 'Upload',
	download: 'Download',
	propagate: 'Spreading',
	tunnel: 'Tunnel',
	ransom: 'Ransom',
	login: 'Login',
	logout: 'Logout',
	register: 'Registration',
	other: ''
};

/** Reads the context plugins give an address; text it does not know is kept as it is. */
export function readPlace(source: AddressSource): Place {
	const context = source.indicator.context?.trim() ?? '';
	const place = { offset: null, detail: null, usage: null, source };
	const config = context.match(/^[a-z_]+ (\w+)$/);
	if (config && Object.hasOwn(USAGES, config[1])) {
		return { ...place, how: 'config', usage: USAGES[config[1]] || null };
	}
	const decoded = context.match(/^decoded string at (\S+) \(routine (\S+?), called at (\S+?)\)$/);
	if (decoded) {
		return {
			...place,
			how: 'decoded',
			offset: decoded[1],
			detail: `Decoded by function ${decoded[2]}, called at ${decoded[3]}`
		};
	}
	const built = context.match(/^(?:stack|tight) string in function (\S+) at (\S+)$/);
	if (built) {
		return { ...place, how: 'decoded', offset: built[2], detail: `Built in function ${built[1]}` };
	}
	const plain = context.match(/^(\w+) string at offset (\S+)$/);
	if (plain) return { ...place, how: 'plain', offset: plain[2] };
	if (/\bmemory\b/i.test(context)) return { ...place, how: 'memory', detail: context };
	return { ...place, how: 'other', detail: context || null };
}

const TYPES: Record<string, { label: string; icon: string }> = {
	'network.url': { label: 'URL', icon: ICONS.globe },
	'network.domain': { label: 'Domain', icon: ICONS.globe },
	'network.ipv4': { label: 'IP address', icon: ICONS.address },
	'network.ipv6': { label: 'IP address', icon: ICONS.address },
	'network.email': { label: 'E-mail', icon: ICONS.mail },
	'network.user_agent': { label: 'User agent', icon: ICONS.window }
};

/** Hosts that certificates, manifests and XML name in any program. */
const USUAL_HOST =
	/(^|\.)(digicert\.com|sectigo\.com|usertrust\.com|globalsign\.(com|net)|verisign\.com|symc[bd]\.com|thawte\.com|entrust\.net|letsencrypt\.org|w3\.org|xmlsoap\.org|openxmlformats\.org|schemas\.microsoft\.com|(crl|www)\.microsoft\.com)$/i;

/** Whether an indicator is an address this component lists. */
export function isAddress(i: Indicator): boolean {
	return kindCategory(i.kind) === 'network' && Object.hasOwn(TYPES, i.kind);
}

interface Address {
	kind: string;
	value: string;
	host: string;
	places: Place[];
}

export function staticAddresses(sources: AddressSource[]): FindingSet | null {
	const found = new Map<string, Address>();
	for (const source of sources) {
		const { kind, value } = source.indicator;
		if (!isAddress(source.indicator)) continue;
		const id = `${kind}|${value}`;
		let address = found.get(id);
		if (!address) {
			address = { kind, value, host: splitUrl(value).host.toLowerCase(), places: [] };
			found.set(id, address);
		}
		address.places.push(readPlace(source));
	}
	if (found.size === 0) return null;
	for (const a of found.values()) {
		a.places.sort((x, y) => ORDER.indexOf(x.how) - ORDER.indexOf(y.how));
	}

	const items = [...found].map(([id, a]): FindingItem => {
		const type = TYPES[a.kind];
		const { lead, host, trail } =
			a.kind === 'network.url' ? splitUrl(a.value) : { lead: '', host: a.value, trail: '' };
		// Only a string in plain sight is a certificate's or a standard's: a decoded one was hidden.
		const usual = a.places.every((p) => p.how === 'plain') && USUAL_HOST.test(a.host);
		const how = a.places[0].how;
		const offset = a.places.find((p) => p.offset)?.offset ?? '';
		return {
			id,
			name: host,
			lead,
			trail,
			path: [],
			icon: type.icon,
			tone: how === 'plain' || how === 'other' ? 'quiet' : 'accent',
			cells: { how: { head: HOW_LABELS[how], faint: true } },
			end: offset,
			at: Number(offset) || 0,
			rank: ORDER.indexOf(how),
			kinds: usual ? [] : unique(a.places.map((p) => p.how)),
			scope: 'sample',
			cause: usual ? 'Certificates and standards' : undefined,
			dim: usual,
			copy: a.value,
			text: [
				a.value,
				type.label,
				...a.places.map(
					(p) =>
						`${HOW_LABELS[p.how]} ${p.usage ?? ''} ${p.detail ?? ''} ${p.offset ?? ''} ${p.source.by}`
				)
			]
				.join(' ')
				.toLowerCase(),
			sort: {
				name: `${a.host}${trail}`,
				how: ORDER.indexOf(how),
				end: Number(offset) || 0
			}
		};
	});

	const details = (item: FindingItem): Details => {
		const a = found.get(item.id)!;
		const usage = unique(a.places.map((p) => p.usage).filter((u) => u !== null)).join(', ');
		const kin =
			a.kind === 'network.url'
				? [...found.values()].filter((x) => x !== a && x.kind === a.kind && x.host === a.host)
				: [];
		const listed = a.places.find((p) => p.how === 'plain' && p.offset && p.source.strings);
		const pairs: [string, string][] = [['Type', TYPES[a.kind].label]];
		if (usage) pairs.push(['Used for', usage]);
		return {
			title: a.value,
			icon: item.icon,
			tone: item.tone,
			actions: [
				{ id: 'copy', label: 'Copy', icon: ICONS.copy, copy: a.value },
				...(a.kind === 'network.user_agent'
					? []
					: [{ id: 'defanged', label: 'Copy defanged', icon: ICONS.copy, copy: defang(a.value) }]),
				{
					id: 'related',
					label: 'Find in other samples',
					icon: ICONS.search,
					small: true,
					href: relatedSamplesHref(a.kind, a.value)
				}
			],
			sections: [
				{ label: '', type: 'pairs', pairs },
				{
					label: 'Found in',
					type: 'rows',
					rows: a.places.map((p) => ({
						name: HOW_LABELS[p.how],
						...(p.offset && { end: p.offset }),
						...(p.detail && { sub: p.detail })
					}))
				},
				...(kin.length
					? [
							{
								label: 'Same host',
								type: 'text' as const,
								lines: unique(kin.map((x) => splitUrl(x.value).trail || '/'))
							}
						]
					: []),
				...(listed
					? [
							{
								label: 'Nearby strings',
								type: 'nearby' as const,
								pluginKey: listed.source.report,
								section: listed.source.strings!,
								offset: Number(listed.offset)
							}
						]
					: []),
				{
					label: '',
					type: 'pairs',
					pairs: [['Source', unique(a.places.map((p) => p.source.by)).join(', ')]]
				}
			]
		};
	};

	return {
		id: 'addresses',
		title: 'Network',
		items,
		parts: new Map(),
		views: ['list'],
		flat: true,
		nameLabel: { tree: 'Value', list: 'Value' },
		nameWidth: { tree: 'minmax(0,2fr)', list: 'minmax(0,2fr)' },
		columns: [{ id: 'how', label: 'How', width: '104px' }],
		endLabel: items.some((i) => i.end) ? 'Offset' : '',
		endWidth: 80,
		kinds: ORDER.map((id) => ({ id, label: HOW_LABELS[id] })),
		searchable: items.length > 5,
		others: false,
		count: (shown) => {
			const own = shown.filter((i) => !i.cause);
			const config = own.filter((i) => i.kinds.includes('config')).length;
			return `${own.length} found${config ? `, ${config} in the configuration` : ''}`;
		},
		details
	};
}

function splitUrl(value: string): { lead: string; host: string; trail: string } {
	const m = value.match(/^([a-z][a-z0-9+.-]*:\/\/)(?:[^/?#@]*@)?(\[[^\]]*\]|[^/:?#]*)(.*)$/i);
	return m ? { lead: m[1], host: m[2], trail: m[3] } : { lead: '', host: value, trail: '' };
}
