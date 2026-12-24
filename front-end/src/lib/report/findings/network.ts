import { relatedSamplesHref } from '#lib/search/query.ts';
import { ICONS } from './icons.ts';
import {
	clock,
	defang,
	plural,
	unique,
	type Actor,
	type DetailRow,
	type Details,
	type FindingItem,
	type FindingSet
} from './item.ts';
import { epoch, timeText, type RunInfo } from './run.ts';
import { addSeen, firstSeen, type Seen } from './seen.ts';
import { extras, number, text, type FindingTable } from './tables.ts';

/** Network of a run: the hosts its processes reached, each a name with the address behind it. */

const LOCAL =
	/^(127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|0\.0\.0\.0$|::1$|fe80:|f[cd][0-9a-f]{2}:)/i;
const USUAL_PORTS = [53, 80, 443];
const PORT_NAMES: Record<number, string> = { 53: 'DNS', 80: 'HTTP', 443: 'HTTPS' };

/** Hosts Windows itself talks to. */
const KNOWN_HOSTS: [RegExp, string][] = [
	[/(^|\.)watson\.([a-z0-9-]+\.)*microsoft\.com$/i, 'Error reporting'],
	[/^settings-win\.data\.microsoft\.com$/i, 'Windows settings']
];

function knownHost(host: string | null): string | undefined {
	return host === null ? undefined : KNOWN_HOSTS.find(([re]) => re.test(host))?.[1];
}

/** How long before a connection the lookup that led to it can be, in seconds. */
const LOOKUP_WINDOW = 1;

interface NetworkEvent {
	report: string;
	by: string;
	dns: boolean;
	destination: string;
	port: number | null;
	pid: string;
	actor: Actor;
	time: string | null;
	count: number;
	extra: [string, string][];
}

interface Destination {
	id: string;
	host: string | null;
	ip: string | null;
	port: number | null;
	local: boolean;
	pid: string;
	actor: Actor;
	connections: NetworkEvent[];
	/** Lookups of the host, whichever process asked. */
	lookups: NetworkEvent[];
	seen: Seen[];
	/** Seconds between the lookup and the connection it was matched to. */
	gap: number | null;
}

const KNOWN = ['kind', 'destination', 'port', 'pid', 'image', 'first_seen', 'time', 'count'];
const KINDS: FindingSet['kinds'] = [
	{ id: 'none', label: 'No connection' },
	{ id: 'bare', label: 'No lookup' },
	{ id: 'port', label: 'Unusual port' },
	{ id: 'local', label: 'Local' }
];

/**
 * The name a connection was made to: the last lookup just before it in the
 * same report, its own process's first. Null when two names fit equally well.
 */
function lookupBefore(
	connection: NetworkEvent,
	lookups: NetworkEvent[]
): { host: string; gap: number } | null {
	const at = epoch(connection.time);
	if (at === null) return null;
	const near = lookups.flatMap((l) => {
		const asked = l.report === connection.report ? epoch(l.time) : null;
		const gap = asked === null ? -1 : at - asked;
		return gap >= 0 && gap <= LOOKUP_WINDOW ? [{ host: l.destination, pid: l.pid, gap }] : [];
	});
	const own = near.filter((l) => l.pid === connection.pid);
	const fits = own.length ? own : near;
	if (unique(fits.map((l) => l.host)).length !== 1) return null;
	return { host: fits[0].host, gap: Math.min(...fits.map((l) => l.gap)) };
}

export function destinations(tables: FindingTable[], run: RunInfo): FindingSet | null {
	const events = tables.flatMap((table) =>
		table.rows.flatMap((row): NetworkEvent[] => {
			const destination = text(row, 'destination');
			if (!destination) return [];
			const dns = /^(dns|lookup|query)$/i.test(text(row, 'kind') ?? '');
			const pid = text(row, 'pid');
			return [
				{
					report: table.report,
					by: table.seenBy,
					dns,
					destination: dns ? destination.toLowerCase().replace(/\.$/, '') : destination,
					port: number(row, 'port'),
					pid: pid ?? '',
					actor: run.actor(pid, text(row, 'image')),
					time: text(row, 'first_seen', 'time'),
					count: number(row, 'count') ?? 1,
					extra: extras(table, row, KNOWN)
				}
			];
		})
	);
	if (events.length === 0) return null;
	const lookups = events.filter((e) => e.dns);
	const found = new Map<string, Destination>();
	const add = (e: NetworkEvent, host: string | null, ip: string | null, gap: number | null) => {
		const local = ip !== null && LOCAL.test(ip);
		const port = local ? null : e.port;
		const id = [e.pid || e.actor.name, host ?? '', ip ?? '', port ?? ''].join('|');
		let d = found.get(id);
		if (!d) {
			d = {
				id,
				host,
				ip,
				port,
				local,
				pid: e.pid,
				actor: e.actor,
				connections: [],
				lookups: host ? lookups.filter((l) => l.destination === host) : [],
				seen: [],
				gap
			};
			found.set(id, d);
		}
		if (!e.dns) d.connections.push(e);
		if (gap !== null && (d.gap === null || gap < d.gap)) d.gap = gap;
		addSeen(d.seen, { report: e.report, by: e.by, time: e.time, count: e.count });
	};
	for (const e of events) {
		if (e.dns) continue;
		if (/[a-z]/i.test(e.destination) && !e.destination.includes(':')) {
			add(e, e.destination.toLowerCase(), null, null);
			continue;
		}
		const name = LOCAL.test(e.destination) ? null : lookupBefore(e, lookups);
		add(e, name?.host ?? null, e.destination, name?.gap ?? null);
	}
	// A lookup of its own row only when nothing was reached under that name.
	const reached = new Set([...found.values()].map((d) => d.host));
	for (const l of lookups) if (!reached.has(l.destination)) add(l, l.destination, null, null);

	const items = [...found.values()].map((d): FindingItem => {
		const { seconds, time } = firstSeen(d.seen, run);
		// A host the sample looked up is the sample's, even when code it injected elsewhere connects.
		const sample = [d.pid, ...d.lookups.map((l) => l.pid)].some((pid) => run.isSample(pid || null));
		const known = knownHost(d.host);
		// Collectors see the same connections, so the most any of them counted is the number.
		const count = connectionCount(d);
		const odd = d.port !== null && !USUAL_PORTS.includes(d.port);
		const bare = d.ip !== null && !d.local && d.host === null;
		const address = d.ip && !d.local ? withPort(d.ip, d.port) : null;
		const name = d.host ?? d.ip!;
		const none = d.connections.length === 0;
		return {
			id: d.id,
			name,
			path: [],
			icon: d.local ? ICONS.local : d.host ? ICONS.globe : ICONS.address,
			tone: sample && !known && !d.local ? 'accent' : 'quiet',
			tag: known ?? (odd ? `Port ${d.port}` : bare ? 'No lookup' : undefined),
			cells: {
				address: {
					head: d.local
						? plural(unique(d.connections.map((e) => e.port)).length, 'port')
						: none
							? 'No connection'
							: !d.host
								? d.port === null
									? ''
									: `Port ${d.port}`
								: (address ?? (d.port === null ? '' : `Port ${d.port}`)),
					faint: none || d.local
				},
				count: { head: none ? '' : count.toLocaleString('en-US'), faint: true }
			},
			...timeText(seconds, time),
			at: seconds ?? Number.MAX_SAFE_INTEGER,
			rank: known || d.local ? 1 : 0,
			kinds: [
				...(none ? ['none'] : []),
				...(bare ? ['bare'] : []),
				...(odd ? ['port'] : []),
				...(d.local ? ['local'] : [])
			],
			scope: sample ? 'sample' : 'other',
			actor: d.actor,
			dim: !sample || !!known,
			copy: d.host && address ? `${d.host} ${address}` : (d.host ?? address ?? d.ip!),
			text: [d.host, d.ip, d.port, d.actor.name, d.pid, known].join(' ').toLowerCase(),
			sort: { name, address: d.ip ?? '', count, end: seconds ?? 0 }
		};
	});

	const details = (item: FindingItem): Details => {
		const d = found.get(item.id)!;
		const actorTime = (e: NetworkEvent): DetailRow => ({
			shape: e.actor.shape,
			name: e.actor.name,
			note: e.actor.pid,
			end: shownTime(e)
		});
		const shownTime = (e: NetworkEvent) => {
			const s = run.seconds(e.report, e.time);
			return s === null ? '' : clock(s);
		};
		const first = (list: NetworkEvent[]) =>
			unique(list.map((e) => e.pid)).map((pid) =>
				list
					.filter((e) => e.pid === pid)
					.reduce((a, b) =>
						(run.seconds(b.report, b.time) ?? Infinity) <
						(run.seconds(a.report, a.time) ?? Infinity)
							? b
							: a
					)
			);
		const own = d.lookups.filter((l) => l.pid === d.pid);
		const extra = [...d.connections, ...own].flatMap((e) => e.extra);
		const value = d.host ?? d.ip!;
		const kind = d.host ? 'network.domain' : value.includes(':') ? 'network.ipv6' : 'network.ipv4';
		const known = knownHost(d.host);
		const pairs = (list: [string, string | null | false | undefined][]) =>
			list.filter((p): p is [string, string] => !!p[1]);
		return {
			title: item.name,
			icon: item.icon,
			tone: item.tone,
			actions: [
				{ id: 'copy', label: 'Copy', icon: ICONS.copy, copy: value },
				{ id: 'defanged', label: 'Copy defanged', icon: ICONS.copy, copy: defang(value) },
				...(d.local
					? []
					: [
							{
								id: 'related',
								label: 'Find in other samples',
								icon: ICONS.search,
								small: true,
								href: relatedSamplesHref(kind, value)
							}
						])
			],
			sections: [
				{
					label: '',
					type: 'pairs',
					pairs: pairs([
						['Address', d.host && d.ip],
						[
							'Port',
							d.port !== null && `${d.port}${PORT_NAMES[d.port] ? ` (${PORT_NAMES[d.port]})` : ''}`
						],
						['Ports', d.local && unique(d.connections.map((e) => e.port)).join(', ')],
						['Cause', known]
					])
				},
				...(d.lookups.length
					? [
							{
								label: 'Looked up by',
								type: 'rows' as const,
								rows: first(own.length ? own : d.lookups).map(actorTime)
							}
						]
					: []),
				...(d.connections.length
					? [
							{
								label: 'Contacted by',
								type: 'rows' as const,
								rows: first(d.connections).map(actorTime)
							}
						]
					: []),
				{
					label: '',
					type: 'pairs',
					pairs: pairs([
						['Name match', d.gap !== null && `By time, ${d.gap.toFixed(1)} s apart`],
						['Connections', d.connections.length > 0 && String(connectionCount(d))],
						...unique(extra.map((p) => p[0])).map((label): [string, string] => [
							label,
							unique(extra.filter((p) => p[0] === label).map((p) => p[1])).join(', ')
						]),
						['Source', unique([...d.connections, ...d.lookups].map((e) => e.by)).join(', ')]
					])
				}
			]
		};
	};

	return {
		id: 'network',
		title: 'Network',
		items,
		parts: new Map(),
		views: ['list'],
		flat: true,
		nameLabel: { tree: 'Destination', list: 'Destination' },
		nameWidth: { tree: 'minmax(0,1.3fr)', list: 'minmax(0,1.3fr)' },
		columns: [
			{ id: 'address', label: 'Address', width: 'minmax(0,1fr)' },
			{ id: 'count', label: 'Connections', width: '96px', wide: true, end: true }
		],
		endLabel: 'Time',
		endWidth: 40,
		kinds: KINDS,
		searchable: items.length > 5,
		others: items.some((i) => i.scope === 'other'),
		count: (shown) => {
			const list = shown.map((i) => found.get(i.id)!);
			const hosts = unique(list.map((d) => d.host).filter(Boolean)).length;
			const ips = unique(
				list
					.filter((d) => !d.local)
					.map((d) => d.ip)
					.filter(Boolean)
			).length;
			return `${plural(hosts, 'domain')}, ${plural(ips, 'address', 'addresses')}`;
		},
		details
	};
}

function withPort(ip: string, port: number | null): string {
	if (port === null) return ip;
	return ip.includes(':') ? `[${ip}]:${port}` : `${ip}:${port}`;
}

function connectionCount(d: Destination): number {
	const byReport = new Map<string, number>();
	for (const e of d.connections) byReport.set(e.report, (byReport.get(e.report) ?? 0) + e.count);
	return Math.max(0, ...byReport.values());
}
