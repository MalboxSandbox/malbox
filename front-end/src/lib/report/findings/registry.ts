import { ICONS } from './icons.ts';
import {
	cutPath,
	plural,
	type Actor,
	type Details,
	type FindingItem,
	type FindingSet
} from './item.ts';
import { actorRow, segments } from './files.ts';
import { epoch, timeText, type RunInfo } from './run.ts';
import { addSeen, firstSeen, seenBy, type Seen } from './seen.ts';
import { extras, text, type FindingTable } from './tables.ts';

/** Registry: the values a run set, one row per value however often it was written. */

type DataType = 'number' | 'text' | 'binary';

export interface RegistryData {
	type: DataType;
	/** As the list shows it. */
	shown: string;
	/** A number in hex. */
	hex: string | null;
	/** Nothing to read: empty, or the collector kept no bytes. */
	faint: boolean;
}

function hexNumber(n: bigint): string {
	const digits = n.toString(16).toUpperCase();
	return `0x${digits.padStart(digits.length > 8 ? 16 : 8, '0')}`;
}

function numberData(n: bigint): RegistryData {
	const hex = hexNumber(n);
	// Large numbers are flags or addresses, which read better in hex.
	return n < 0x80000000n
		? { type: 'number', shown: String(n), hex, faint: false }
		: { type: 'number', shown: hex, hex: null, faint: false };
}

/** Value data as collectors write it: Sysmon-style `DWORD (0x…)`, or the plain value. */
export function registryData(raw: string | null): RegistryData {
	const v = raw ?? '';
	const dword = v.match(/^DWORD \(0x([0-9a-f]+)\)$/i);
	if (dword) return numberData(BigInt(`0x${dword[1]}`));
	const qword = v.match(/^QWORD \(0x([0-9a-f]+)-0x([0-9a-f]+)\)$/i);
	if (qword) return numberData((BigInt(`0x${qword[1]}`) << 32n) | BigInt(`0x${qword[2]}`));
	if (/^-?\d{1,19}$/.test(v)) {
		const n = BigInt(v);
		return numberData(n < 0n ? BigInt.asUintN(n >= -0x80000000n ? 32 : 64, n) : n);
	}
	const none = { type: 'binary' as const, hex: null, faint: true };
	if (v === 'Binary Data') return { ...none, shown: 'Not recorded' };
	const sized = v.match(/^<bytes:(\d+)>$/);
	if (sized) return { ...none, shown: `${plural(Number(sized[1]), 'byte')}, not recorded` };
	if (v === '') return { type: 'text', shown: 'Empty', hex: null, faint: true };
	// eslint-disable-next-line no-control-regex -- control characters mean bytes read as text
	if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/.test(v)) {
		const bytes = [...v].map((c) => c.charCodeAt(0).toString(16).padStart(2, '0'));
		return { type: 'binary', shown: bytes.join(' '), hex: null, faint: false };
	}
	return { type: 'text', shown: v.replace(/\s*\r?\n\s*/g, ', '), hex: null, faint: false };
}

/** A key the way regedit names it, whichever way the collector wrote it. */
export function registryPath(key: string): string {
	let path = key.replace(/\\{2,}/g, '\\').replace(/\\$/, '');
	path = path
		.replace(/^HKEY_LOCAL_MACHINE(?=\\|$)/i, 'HKLM')
		.replace(/^HKEY_CURRENT_USER(?=\\|$)/i, 'HKCU')
		.replace(/^HKEY_CLASSES_ROOT(?=\\|$)/i, 'HKCR')
		.replace(/^HKEY_USERS(?=\\|$)/i, 'HKU')
		.replace(/^HKU\\S-1-5-21-[\d-]+_Classes(?=\\|$)/i, 'HKCU\\Software\\Classes')
		.replace(/^HKU\\S-1-5-21-[\d-]+(?=\\|$)/i, 'HKCU')
		.replace(/^(HK\w+)\\SOFTWARE(?=\\|$)/, '$1\\Software');
	// Keys that can only have been written through their default value.
	if (
		/\\(DefaultIcon|command|InprocServer32|LocalServer32)$/i.test(path) ||
		/\\Classes\\AppX\w+$/i.test(path)
	) {
		path += '\\(Default)';
	}
	return /^(HK|\\)/i.test(path) ? path : `…\\${path}`;
}

type Area = 'autostart' | 'service' | 'handler' | 'security' | 'network';

const AREAS: [RegExp, Area][] = [
	[
		/\\CurrentVersion\\Run(Once|Services)?\\|Winlogon|Image File Execution|AppInit_DLLs|Active Setup|TaskCache\\/i,
		'autostart'
	],
	[/FirewallPolicy|Windows Defender|Security Center|\\Policies\\|\\Control\\Lsa/i, 'security'],
	[/\\Services\\|\\(BITS|VaultSvc)\\/i, 'service'],
	[/\\shell\\open\\|InprocServer32|LocalServer32|\\shellex\\/i, 'handler'],
	[/Internet Settings|\\Tracing\\RAS/i, 'network']
];

const KINDS: FindingSet['kinds'] = [
	{ id: 'hit', label: 'Detections', icon: ICONS.alert, tone: 'hit' },
	{ id: 'autostart', label: 'Autostart', icon: ICONS.autostart },
	{ id: 'service', label: 'Services', icon: ICONS.service },
	{ id: 'handler', label: 'File handlers', icon: ICONS.external },
	{ id: 'security', label: 'Security', icon: ICONS.shield },
	{ id: 'network', label: 'Network', icon: ICONS.globe }
];

function cause(path: string): string | undefined {
	if (/\\ZoneMap\\|\\Tracing\\(\w+_)?RAS/i.test(path)) return 'Windows networking';
	if (/\\Services\\[^\\]+\\Linkage\\/i.test(path)) return '.NET runtime';
	return undefined;
}

const TYPE_ICONS: Record<DataType, string> = {
	number: ICONS.number,
	text: ICONS.text,
	binary: ICONS.binary
};
const TYPE_LABELS: Record<DataType, string> = { number: 'Number', text: 'Text', binary: 'Binary' };

interface RegistryRecord {
	path: string;
	actors: Actor[];
	seen: Seen[];
	/** Every write, to show how the value changed. */
	writes: { report: string; time: string | null; data: RegistryData }[];
	extra: [string, string][];
}

const KNOWN = ['time', 'pid', 'image', 'key', 'details', 'data', 'value', 'count'];

export function registryValues(
	tables: FindingTable[],
	run: RunInfo,
	/** The rule that matched a row, by its path. */
	hits: ReadonlyMap<string, string>
): FindingSet | null {
	const records = new Map<string, RegistryRecord>();
	for (const table of tables) {
		for (const row of table.rows) {
			const key = text(row, 'key');
			if (!key) continue;
			const path = registryPath(key);
			let record = records.get(path.toLowerCase());
			if (!record) {
				record = { path, actors: [], seen: [], writes: [], extra: [] };
				records.set(path.toLowerCase(), record);
			}
			const pid = text(row, 'pid');
			const time = text(row, 'time');
			if (!record.actors.some((a) => a.pid === (pid ?? ''))) {
				record.actors.push(run.actor(pid, text(row, 'image')));
			}
			addSeen(record.seen, {
				report: table.report,
				by: table.seenBy,
				time,
				count: Number(row.count) || 1
			});
			const data = registryData(text(row, 'details', 'data', 'value'));
			record.writes.push({ report: table.report, time, data });
			record.extra.push(...extras(table, row, KNOWN));
		}
	}
	if (records.size === 0) return null;

	/** The last write that says what was written, else the last one. */
	const current = (r: RegistryRecord): RegistryData => {
		const last = (list: RegistryRecord['writes']) =>
			list.reduce<RegistryRecord['writes'][number] | null>((a, b) => {
				const at = (w: RegistryRecord['writes'][number]) => run.seconds(w.report, w.time) ?? 0;
				return a && at(a) > at(b) ? a : b;
			}, null);
		const known = r.writes.filter((w) => !/not recorded$/i.test(w.data.shown));
		return (last(known) ?? last(r.writes))!.data;
	};

	const items = [...records].map(([id, r]): FindingItem => {
		const at = r.path.lastIndexOf('\\');
		const name = r.path.slice(at + 1);
		const key = r.path.slice(0, Math.max(at, 0));
		const data = current(r);
		const hit = hits.get(id);
		const sample = r.actors.some((a) => run.isSample(a.pid || null));
		const why = cause(r.path);
		const area = AREAS.find(([re]) => re.test(r.path))?.[1];
		const { seconds, time } = firstSeen(r.seen, run);
		return {
			id,
			name,
			path: r.path.startsWith('…')
				? [{ key: '…', label: 'Incomplete keys' }, ...segments(key.slice(2))]
				: segments(key),
			icon: TYPE_ICONS[data.type],
			tone: hit ? 'hit' : 'quiet',
			...(hit && { hit, reason: `Detection: ${hit}` }),
			cells: {
				data: { head: data.shown, faint: data.faint, title: data.shown.slice(0, 500) },
				key: { ...cutPath(key), title: key, faint: true }
			},
			...timeText(seconds, time),
			at: seconds ?? Number.MAX_SAFE_INTEGER,
			rank: hit ? 0 : 1,
			// A runtime's own bookkeeping is not what the area is about.
			kinds: [...(hit ? ['hit'] : []), ...(area && !why ? [area] : [])],
			scope: sample ? 'sample' : 'other',
			actor: r.actors[0],
			cause: why,
			dim: !sample && !hit,
			copy: `${r.path} = ${data.shown}`,
			text: [r.path, data.shown, ...r.actors.map((a) => `${a.name} ${a.pid}`)]
				.join(' ')
				.toLowerCase(),
			sort: {
				name: name.toLowerCase(),
				data: data.shown.toLowerCase(),
				key: key.toLowerCase(),
				end: seconds ?? 0
			}
		};
	});

	const details = (item: FindingItem): Details => {
		const r = records.get(item.id)!;
		const data = current(r);
		const key = r.path.slice(0, r.path.lastIndexOf('\\'));
		return {
			title: item.name,
			sub: [TYPE_LABELS[data.type], item.cause].filter(Boolean).join(' · '),
			icon: item.icon,
			tone: item.tone,
			actions: [
				{ id: 'key', label: 'Copy key', icon: ICONS.copy, copy: key },
				{ id: 'data', label: 'Copy data', icon: ICONS.copy, copy: data.shown }
			],
			...(item.hit && { hit: { rule: item.hit } }),
			sections: [
				{
					label: 'Data',
					type: 'value',
					text: data.shown,
					faint: data.faint,
					...(data.hex && { hex: data.hex })
				},
				{ label: 'Key', type: 'text', lines: [key] },
				...(changes(r).length > 1
					? [{ label: 'Changes', type: 'rows' as const, rows: changes(r).slice(-6) }]
					: []),
				...(r.extra.length
					? [{ label: 'More', type: 'pairs' as const, pairs: r.extra.slice(0, 12) }]
					: []),
				{ label: 'Set by', type: 'rows', rows: r.actors.map(actorRow) },
				seenBy(r.seen, run, 'write')
			]
		};
	};

	/** Each different value in order, from the collector that saw the most of them. */
	const changes = (r: RegistryRecord) => {
		const byReport = new Map<string, { name: string; end: string }[]>();
		const writes = r.writes.toSorted((a, b) => (epoch(a.time) ?? 0) - (epoch(b.time) ?? 0));
		for (const w of writes) {
			const list = byReport.get(w.report) ?? [];
			if (list.at(-1)?.name !== w.data.shown) {
				list.push({ name: w.data.shown, end: timeText(run.seconds(w.report, w.time), w.time).end });
			}
			byReport.set(w.report, list);
		}
		return [...byReport.values()].reduce((a, b) => (b.length > a.length ? b : a), []);
	};

	return {
		id: 'registry',
		title: 'Registry',
		items,
		parts: new Map(),
		views: ['tree', 'list'],
		flat: false,
		inline: true,
		nameLabel: { tree: 'Name', list: 'Name' },
		nameWidth: { tree: 'minmax(0,1.2fr)', list: 'minmax(0,1fr)' },
		columns: [
			{ id: 'data', label: 'Data', width: 'minmax(0,1fr)' },
			{ id: 'key', label: 'Key', width: 'minmax(0,1.2fr)', view: 'list', roomy: true }
		],
		endLabel: 'Time',
		endWidth: 40,
		kinds: KINDS,
		searchable: items.length > 5,
		others: items.some((i) => i.scope === 'other'),
		count: (shown, filtered) =>
			plural(shown.length, 'value') +
			(!filtered && !shown.some((i) => i.kinds.includes('autostart')) ? ', no autostart' : ''),
		details
	};
}
