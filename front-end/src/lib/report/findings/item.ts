import type { ProcessNode } from '#lib/report/processes.ts';

/**
 * What the finding components (Files, Registry, Network, Detections) share: a
 * finding as one row, and what its details show. Each kind of finding turns
 * the tables plugins report into a `FindingSet`; `rows.ts` and
 * `FindingList.svelte` draw any of them.
 */

/** `hit` and `warn` are detections, `accent` marks what matters most, `quiet` the rest. */
export type Tone = 'hit' | 'warn' | 'accent' | 'quiet';

export type FindingSetId = 'files' | 'registry' | 'network' | 'addresses' | 'detections';

/** The hexagon of a process. */
export type Shape = Pick<ProcessNode, 'kind' | 'outside' | 'severity'>;

/** A process that did something, as rows and details name it. */
export interface Actor {
	pid: string;
	name: string;
	shape: Shape;
}

/** One cell beside the name. `head` is cut when there is no room, `tail` stays. */
export interface Cell {
	head: string;
	tail?: string;
	/** Smaller text after it, such as a PID. */
	note?: string;
	faint?: boolean;
	title?: string;
}

/** One folder (or place) a finding is in; `key` tells apart two of the same name. */
export interface Segment {
	key: string;
	label: string;
}

/** Opens another finding, or scrolls to a section of the tab. */
export type Target = { set: FindingSetId; item: string } | { anchor: string };

export interface FindingItem {
	id: string;
	name: string;
	/** Greyed text before and after the name, such as a URL's scheme and path. */
	lead?: string;
	trail?: string;
	path: Segment[];
	/** The key it has as a segment of the findings inside it. */
	key?: string;
	icon: string;
	tone: Tone;
	/** Drawn like a folder: no tile. */
	folder?: boolean;
	/** Why it is marked, as the icon's tooltip. */
	reason?: string;
	/** Matched by a rule: stands above everything else. */
	hit?: string;
	/** Tag after the name. */
	tag?: string;
	/** Greyed text after the name in the tree. */
	about?: string;
	size?: string;
	cells: Record<string, Cell>;
	/** The last column: a time or an offset, and its full form. */
	end: string;
	endTitle?: string;
	/** Position in time or in the file. */
	at: number;
	/** Lower comes first. */
	rank: number;
	kinds: string[];
	/** `sample`: done by the sample or found in it. `other`: another process. `sandbox`: Malbox's own tools. */
	scope: 'sample' | 'other' | 'sandbox';
	/** The process it is listed under when `scope` is `other`. */
	actor?: Actor;
	/** A known, harmless cause it is folded under. */
	cause?: string;
	/** Folded under its cause in the tree as well. */
	folded?: boolean;
	dim?: boolean;
	/** The same finding in several places has one row in the list. */
	same?: string;
	copy: string;
	/** Lowercase text the filter searches. */
	text: string;
	sort: Record<string, string | number>;
}

/** What a tree node is when it is not a plain folder: a file, or a process. */
export interface Part {
	icon?: string;
	tone?: Tone;
	shape?: Shape;
	/** PID or size. */
	note?: string;
	tag?: string;
}

export interface Column {
	id: string;
	label: string;
	/** Grid track. */
	width: string;
	/** Views it shows in; both by default. */
	view?: FindingView;
	/** Left out while the details are open. */
	roomy?: boolean;
	/** Left out on narrow screens. */
	wide?: boolean;
	end?: boolean;
}

export type FindingView = 'tree' | 'list';

export interface FindingSet {
	id: FindingSetId;
	title: string;
	items: FindingItem[];
	/** By the joined keys of a path (`pathKey`). */
	parts: Map<string, Part>;
	/** The views it has, the default first. */
	views: FindingView[];
	/** One line per finding with plain icons, details as label and value side by side. */
	flat: boolean;
	/** A folder holding one finding takes one row. */
	inline?: boolean;
	/** The tree goes by rank inside a folder, findings before folders; otherwise by time. */
	ranked?: boolean;
	nameLabel: Record<FindingView, string>;
	nameWidth: Record<FindingView, string>;
	columns: Column[];
	endLabel: string;
	endWidth: number;
	kinds: { id: string; label: string; icon?: string; tone?: Tone }[];
	/** Shows the filter; short sets need none. */
	searchable: boolean;
	/** Whether other processes did something too, for the Sample / All processes switch. */
	others: boolean;
	/** The heading's count, answering the first question about these findings. */
	count: (items: FindingItem[], filtered: boolean) => string;
	details: (item: FindingItem) => Details;
}

export interface DetailRow {
	shape?: Shape;
	icon?: string;
	tone?: Tone;
	/** Drawn as a label instead of plain text. */
	tag?: boolean;
	name: string;
	note?: string;
	sub?: string;
	end?: string;
	href?: string;
	/** Selects another place of the same finding. */
	pick?: string;
	on?: boolean;
}

/** A string or pattern a rule matched. */
export interface PatternMatch {
	id: string;
	text: string;
	encoding: string | null;
	count: number;
	offset: number | null;
	/** The bytes in the file, when the plugin reported them. */
	bytes: number[] | null;
}

export type DetailSection = { label: string } & (
	| { type: 'text'; lines: string[]; faint?: boolean; clip?: boolean }
	| { type: 'value'; text: string; faint?: boolean; hex?: string }
	| { type: 'rows'; rows: DetailRow[] }
	| { type: 'matches'; matches: PatternMatch[] }
	| { type: 'pairs'; pairs: [string, string][]; href?: string }
	/** Strings next to one in the file; they load on request. */
	| { type: 'nearby'; pluginKey: string; section: string; offset: number }
);

export interface DetailAction {
	id: string;
	label: string;
	icon: string;
	/** Shown as an icon alone. */
	small?: boolean;
	copy?: string;
	href?: string;
	/** File name to save `href` as. */
	download?: string;
	target?: Target;
}

export interface Details {
	title: string;
	sub?: string;
	about?: string;
	icon: string;
	tone: Tone;
	actions: DetailAction[];
	/** The rule that matched it. */
	hit?: { rule: string };
	sections: DetailSection[];
}

export function pathKey(path: Segment[]): string {
	return path.map((s) => s.key.toLowerCase()).join('\n');
}

const numbers = new Intl.NumberFormat('en-US');

export function plural(n: number, one: string, many = `${one}s`): string {
	return `${numbers.format(n)} ${n === 1 ? one : many}`;
}

export function unique<T>(list: T[]): T[] {
	return [...new Set(list)];
}

/** Seconds as `1:05`, or `1:02:05` past an hour. */
export function clock(seconds: number): string {
	const s = Math.max(0, Math.floor(seconds));
	const pad = (n: number) => String(n).padStart(2, '0');
	const h = Math.floor(s / 3600);
	const m = Math.floor(s / 60) % 60;
	return h ? `${h}:${pad(m)}:${pad(s % 60)}` : `${m}:${pad(s % 60)}`;
}

/** The end of a long name says the most, so the start gives way. */
export function cutName(name: string): Pick<Cell, 'head' | 'tail'> {
	return name.length > 34 ? { head: name.slice(0, -10), tail: name.slice(-10) } : { head: name };
}

/** A folder path that keeps its last one or two folders. */
export function cutPath(path: string): Pick<Cell, 'head' | 'tail'> {
	const parts = path.split('\\');
	if (parts.length < 3) return { head: path };
	const two = parts.slice(-2).join('\\');
	const tail = two.length <= 26 ? two : parts[parts.length - 1];
	return { head: path.slice(0, -tail.length), tail };
}

/** An address that cannot be opened by accident. */
export function defang(value: string): string {
	const url = value.match(/^([a-z][a-z0-9+.-]*):\/\/([^/?#]*)(.*)$/i);
	if (!url) return value.replace(/@/g, '[@]').replace(/\./g, '[.]');
	const scheme = url[1].replace(/^http/i, 'hxxp');
	return `${scheme}://${url[2].replace(/@/g, '[@]').replace(/\./g, '[.]')}${url[3]}`;
}
