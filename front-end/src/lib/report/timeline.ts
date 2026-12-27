import type { TimelineEvent } from '#lib/api/types.ts';
import { registryPath } from './findings/registry.ts';
import { plural, unique } from './findings/item.ts';

/**
 * The timeline block as an event log: what each event did, to what and by
 * which process, read from the label collectors write ("File created C:\…",
 * "Registry value set HKCU\…") and from `meta`. Bursts of alike events fold
 * into one row, identical ones stack, and the strip above shows when things
 * happened.
 */

export type EventKind = 'process' | 'file' | 'registry' | 'dns' | 'connection' | 'wmi' | 'step';

/** What a chip shows only: DNS lookups and connections are both network. */
export type KindGroup = 'process' | 'file' | 'registry' | 'network' | 'wmi' | 'step';

export const KINDS: Record<EventKind, { group: KindGroup; one: string }> = {
	process: { group: 'process', one: 'Process started' },
	file: { group: 'file', one: 'File created' },
	registry: { group: 'registry', one: 'Registry value set' },
	dns: { group: 'network', one: 'DNS lookup' },
	connection: { group: 'network', one: 'Connection' },
	wmi: { group: 'wmi', one: 'WMI activity' },
	step: { group: 'step', one: 'Step' }
};

export const GROUPS: [KindGroup, string][] = [
	['process', 'Processes'],
	['file', 'Files'],
	['registry', 'Registry'],
	['network', 'Network'],
	['wmi', 'WMI'],
	['step', 'Steps']
];

export interface TimelineItem {
	index: number;
	/** From the first event. */
	seconds: number;
	/** Milliseconds since 1970, when the time is a date. */
	date: number | null;
	kind: EventKind;
	label: string;
	/** What it acted on, in full: a path, a key, a command line, a host. */
	object: string;
	/** The part a row leads with: a file or value name, a host. */
	name: string;
	/** Where it is, shortened: a folder, a key, arguments. */
	place: string;
	/** The folder or key it is in, in full; events of one burst share it. */
	parent: string;
	/** A step's own word, as a tag: "Launch", "Ready". */
	tag: string;
	pid: string | null;
	image: string | null;
	/** Done by the sample or what it started; everything is when the sample is unknown. */
	sample: boolean;
	severity: string | null;
	technique: string | null;
	apis: string[];
	/** Other `meta` fields, as text. */
	extra: [string, string][];
}

const RELATIVE = /^\s*T?\+?(\d+(?:\.\d+)?)\s*s?\s*$/i;

/**
 * `ts` is either a relative offset (`T+1.2s`, `+3s`, `12.5`) or an absolute
 * ISO 8601 timestamp. Returns seconds on a common scale: relative offsets as-is,
 * absolute timestamps relative to the earliest absolute timestamp.
 */
export function toSeconds(stamps: string[]): number[] {
	const abs = stamps.map((ts) => (RELATIVE.test(ts) ? NaN : Date.parse(ts)));
	let origin = Infinity;
	for (const ms of abs) if (ms < origin) origin = ms;
	return stamps.map((ts, i) => {
		const rel = ts.match(RELATIVE);
		if (rel) return parseFloat(rel[1]);
		return Number.isNaN(abs[i]) ? 0 : (abs[i] - origin) / 1000;
	});
}

const LABELS: [EventKind, RegExp][] = [
	['process', /^Process started:?\s*(.+?)(?:\s+\(PID (\d+)\))?$/i],
	['file', /^File (?:created|written):?\s+(.+)$/i],
	['registry', /^Registry value set:?\s+(.+)$/i],
	['dns', /^DNS (?:query|lookup):?\s+(.+)$/i],
	['connection', /^Connection to:?\s+(.+)$/i],
	['wmi', /^WMI activity:?\s*(.*)$/i]
];

const leaf = (s: string) => s.slice(s.lastIndexOf('\\') + 1);
const folder = (s: string) => s.slice(0, Math.max(s.lastIndexOf('\\'), 0));

/** A long path keeps its root and its last `keep` parts. */
export function shortPath(path: string, keep: number): string {
	const parts = path.split('\\');
	return parts.length > keep + 2 ? `${parts[0]}\\…\\${parts.slice(-keep).join('\\')}` : path;
}

/** A program's path and its arguments: `"C:\a b\x.exe" -s` or `C:\x.exe -s`. */
function command(text: string): [string, string] {
	const quoted = text.match(/^"([^"]+)"\s*(.*)$/);
	if (quoted) return [quoted[1], quoted[2]];
	const exe = text.match(/^(.*?\.(?:exe|com|scr|bat|cmd|dll))(?:\s+(.*))?$/i);
	return exe ? [exe[1], exe[2] ?? ''] : [text, ''];
}

/** A file name too long for a row keeps its start and its end. */
function shortName(name: string): string {
	return name.length > 28 ? `${name.slice(0, 8)}…${name.slice(-12)}` : name;
}

function words(kind: EventKind, object: string): Pick<TimelineItem, 'name' | 'place' | 'parent'> {
	switch (kind) {
		case 'file':
			return { name: leaf(object), place: shortPath(folder(object), 3), parent: folder(object) };
		case 'registry': {
			const path = registryPath(object);
			return { name: leaf(path), place: shortPath(folder(path), 2), parent: folder(path) };
		}
		case 'process': {
			const [path, args] = command(object);
			return {
				name: shortName(leaf(path)),
				place: args || shortPath(folder(path), 2),
				parent: path
			};
		}
		default:
			return { name: object, place: '', parent: object };
	}
}

const text = (v: unknown) =>
	typeof v === 'string' && v ? v : typeof v === 'number' ? String(v) : null;

/**
 * The events in time order. `sample` holds the PIDs of the sample and what it
 * started; without it the process that started first is taken for the sample.
 */
export function parseTimeline(
	events: TimelineEvent[],
	sample?: ReadonlySet<string>
): TimelineItem[] {
	const seconds = toSeconds(events.map((e) => e.ts));
	const items = events.map((e, index): TimelineItem => {
		const meta = (e.meta && typeof e.meta === 'object' ? e.meta : {}) as Record<string, unknown>;
		let kind: EventKind = 'step';
		let object = e.label;
		let tag = '';
		let pid = text(meta.pid);
		const own = text(meta.kind) as EventKind | null;
		if (own && own in KINDS && text(meta.object)) {
			kind = own;
			object = text(meta.object)!;
		} else {
			const known = LABELS.find(([, re]) => re.test(e.label));
			if (known) {
				const m = e.label.match(known[1])!;
				kind = known[0];
				object = m[1].trim();
				if (kind === 'process') pid ??= m[2] ?? null;
			} else {
				const step = e.label.match(/^([a-z][\w.-]*):\s+(.+)$/i);
				if (step) {
					const word = step[1].replace(/[._-]/g, ' ');
					tag = word[0].toUpperCase() + word.slice(1);
					object = step[2];
				}
			}
		}
		if (kind === 'registry') object = object.replace(/\\{2,}/g, '\\');
		const apis = Array.isArray(meta.apis)
			? meta.apis.map(String)
			: text(meta.api)
				? [text(meta.api)!]
				: [];
		const skip = new Set(['pid', 'image', 'kind', 'object', 'technique', 'api', 'apis']);
		const extra = Object.entries(meta)
			.filter(([k, v]) => !skip.has(k) && v !== null && v !== undefined && v !== '')
			.map(([k, v]): [string, string] => [
				k,
				Array.isArray(v) ? v.join(', ') : typeof v === 'object' ? JSON.stringify(v) : String(v)
			]);
		const date = RELATIVE.test(e.ts) ? NaN : Date.parse(e.ts);
		return {
			index,
			seconds: seconds[index],
			date: Number.isNaN(date) ? null : date,
			kind,
			label: e.label,
			object,
			...words(kind, object),
			tag,
			pid,
			image: text(meta.image),
			sample: true,
			severity: text(e.severity)?.toLowerCase() ?? null,
			technique: text(meta.technique),
			apis,
			extra
		};
	});
	items.sort((a, b) => a.seconds - b.seconds || a.index - b.index);
	const pids = sample?.size ? sample : firstStarted(items);
	if (pids.size && items.some((i) => i.pid !== null)) {
		for (const i of items) i.sample = i.pid !== null && pids.has(i.pid);
	}
	return items;
}

function firstStarted(items: TimelineItem[]): Set<string> {
	const first = items.find((i) => i.kind === 'process' && i.pid !== null);
	return new Set(first ? [first.pid!] : []);
}

/** Seconds as `0:04.8` (or with more `digits`), `1:02:04.8` past an hour. */
export function offset(seconds: number, digits = 1): string {
	const f = 10 ** digits;
	const r = Math.round(Math.max(0, seconds) * f) / f;
	const h = Math.floor(r / 3600);
	const m = Math.floor(r / 60) % 60;
	const s = (r % 60).toFixed(digits).padStart(digits ? digits + 3 : 2, '0');
	return h ? `${h}:${String(m).padStart(2, '0')}:${s}` : `${m}:${s}`;
}

/** A stretch of time in words: `16 ms`, `8.5 s`, `3 min 30 s`. */
export function duration(seconds: number): string {
	if (seconds < 1) return `${Math.round(seconds * 1000)} ms`;
	if (seconds < 60) return `${Math.round(seconds * 10) / 10} s`;
	const s = Math.round(seconds);
	const m = Math.floor(s / 60);
	return s % 60 ? `${m} min ${s % 60} s` : `${m} min`;
}

/** What the section's heading says: how many events over how long. */
export function summary(events: TimelineEvent[]): string {
	if (!events.length) return '';
	const length = Math.max(...toSeconds(events.map((e) => e.ts)));
	const known = events.some((e) => LABELS.some(([, re]) => re.test(e.label)));
	return `${plural(events.length, known ? 'event' : 'step')}, ${duration(length)}`;
}

/** The same event again (same thing, same process, under a second later), drawn once as ×N. */
export interface Stacked {
	item: TimelineItem;
	count: number;
	last: number;
	all: TimelineItem[];
}

function stack(items: TimelineItem[]): Stacked[] {
	const out: Stacked[] = [];
	for (const item of items) {
		const top = out[out.length - 1];
		if (
			top &&
			top.item.kind === item.kind &&
			top.item.pid === item.pid &&
			top.item.object === item.object &&
			item.seconds - top.last <= 1
		) {
			top.count++;
			top.last = item.seconds;
			top.all.push(item);
		} else out.push({ item, count: 1, last: item.seconds, all: [item] });
	}
	return out;
}

const BURST = 3;
const QUIET = 5;

/** Three or more files or values by one process in one folder or key, under a second apart. */
function group(stacked: Stacked[]): ({ one: Stacked } | { burst: Stacked[] })[] {
	const out: ({ one: Stacked } | { burst: Stacked[] })[] = [];
	const alike = (a: TimelineItem, b: TimelineItem) =>
		a.kind === b.kind && a.pid === b.pid && a.parent === b.parent;
	for (let i = 0; i < stacked.length; ) {
		let j = i + 1;
		const first = stacked[i].item;
		if (first.kind === 'file' || first.kind === 'registry') {
			while (
				j < stacked.length &&
				alike(stacked[j].item, first) &&
				stacked[j].item.seconds - stacked[j - 1].last <= 1
			)
				j++;
		}
		const run = stacked.slice(i, j);
		if (run.length >= BURST) out.push({ burst: run });
		else run.forEach((one) => out.push({ one }));
		i = j;
	}
	return out;
}

export type TimelineRow =
	| { type: 'event'; id: string; item: TimelineItem; count: number; inside: boolean }
	| {
			type: 'burst';
			id: string;
			item: TimelineItem;
			/** The folder or key's own name. */
			name: string;
			/** What is in it, by name. */
			names: string;
			count: number;
			open: boolean;
			parts: Stacked[];
	  }
	| { type: 'quiet'; id: string; seconds: number }
	| { type: 'more'; id: string; count: number };

export interface RowOptions {
	/** Bursts the user opened, by row id. */
	open: Record<string, boolean>;
	/** Rows shown before a Show more. */
	limit: number;
	/** Lines for stretches of 5 s or more with nothing. */
	quiet?: boolean;
}

export function timelineRows(items: TimelineItem[], options: RowOptions): TimelineRow[] {
	const out: TimelineRow[] = [];
	let previous: number | null = null;
	let shown = 0;
	for (const g of group(stack(items))) {
		const first = 'one' in g ? g.one.item : g.burst[0].item;
		const last = 'one' in g ? g.one.last : g.burst[g.burst.length - 1].last;
		if (shown >= options.limit) {
			shown++;
			continue;
		}
		if (options.quiet !== false && previous !== null && first.seconds - previous >= QUIET) {
			out.push({ type: 'quiet', id: `q${first.index}`, seconds: first.seconds - previous });
		}
		previous = last;
		shown++;
		if ('one' in g) {
			out.push({
				type: 'event',
				id: `e${first.index}`,
				item: first,
				count: g.one.count,
				inside: false
			});
			continue;
		}
		const id = `b${first.index}`;
		const open = !!options.open[id];
		out.push({
			type: 'burst',
			id,
			item: first,
			name: leaf(first.parent),
			names: unique(g.burst.map((s) => s.item.name)).join(', '),
			count: g.burst.reduce((n, s) => n + s.count, 0),
			open,
			parts: g.burst
		});
		if (open) {
			for (const s of g.burst) {
				out.push({
					type: 'event',
					id: `e${s.item.index}`,
					item: s.item,
					count: s.count,
					inside: true
				});
			}
		}
	}
	if (shown > options.limit) out.push({ type: 'more', id: 'more', count: shown - options.limit });
	return out;
}

/** Events per slice of the run, the sample's apart from everyone else's. */
export interface Slice {
	from: number;
	to: number;
	sample: number;
	other: number;
}

export function activity(items: TimelineItem[], length: number, count: number): Slice[] {
	const width = Math.max(length, 1e-6) / count;
	const out = Array.from(
		{ length: count },
		(_, i): Slice => ({
			from: i * width,
			to: (i + 1) * width,
			sample: 0,
			other: 0
		})
	);
	for (const item of items) {
		const slice = out[Math.min(count - 1, Math.floor(item.seconds / width))];
		if (item.sample) slice.sample++;
		else slice.other++;
	}
	return out;
}

/** Labels under the strip: about eight, at round numbers. */
export function timeTicks(length: number): { seconds: number; label: string; at: number }[] {
	const steps = [0.1, 0.2, 0.5, 1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600];
	const step = steps.find((s) => length / s <= 8) ?? Math.ceil(length / 8 / 3600) * 3600;
	const out = [];
	for (let t = 0; t <= length + 1e-9; t += step) {
		out.push({ seconds: t, label: offset(t, step < 1 ? 1 : 0), at: length ? t / length : 0 });
	}
	return out;
}
