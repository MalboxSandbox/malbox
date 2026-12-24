import {
	pathKey,
	unique,
	type Actor,
	type FindingItem,
	type FindingSet,
	type FindingView,
	type Part,
	type Segment
} from './item.ts';

/** Turns findings into the rows a tree or list shows, whatever they are about. */

export interface ListState {
	view: FindingView;
	/** What the sample did, or every process. */
	scope: 'sample' | 'all';
	query: string;
	/** Id of the one kind to show, `''` for every kind. */
	kind: string;
	/** Folders and groups the user opened or closed, by row key. */
	open: Record<string, boolean>;
	/** How many entries a long folder shows, by row key. */
	more: Record<string, number>;
	/** Column the list is sorted by, `''` for its own order. */
	sort: string;
	desc: boolean;
}

export type Row = { key: string; depth: number } & (
	| {
			type: 'item';
			item: FindingItem;
			/** Folders written before the name when the row stands for them too. */
			lead: string;
			/** Whether what it holds is shown; undefined when it holds nothing. */
			open?: boolean;
	  }
	| {
			type: 'folder';
			/** The folders before the last one, which may be cut. */
			lead: string;
			label: string;
			part: Part | null;
			open: boolean;
			/** How many findings are inside, when the row says so. */
			count: number | null;
			tag: string;
			/** When its first finding was made, for a closed folder. */
			end: string;
			hit: boolean;
			dim: boolean;
	  }
	/** Findings that matter less, by process or by cause. */
	| {
			type: 'group';
			label: string;
			actor: Actor | null;
			count: number;
			open: boolean;
			first: boolean;
	  }
	| { type: 'more'; count: number; list: string; next: number }
);

interface Folder {
	key: string;
	segments: Segment[];
	part: Part | null;
	folders: Folder[];
	items: FindingItem[];
	/** The finding this folder is, such as an archive with files in it. */
	own: FindingItem | null;
	all: FindingItem[];
	at: number;
	rank: number;
}

const PER_FOLDER = 8;
const PER_LIST = 14;
const ROOTS = 12;
const GROUPS = 9;
const STEP = 30;

/** A list is cut only when that hides more than the line saying so takes. */
function cut<T>(list: T[], limit: number): T[] {
	return list.length <= limit + 2 ? list : list.slice(0, limit);
}

function first(items: FindingItem[]): number {
	return items.reduce((a, i) => Math.min(a, i.at), Number.MAX_SAFE_INTEGER);
}

function itemRank(set: FindingSet, i: FindingItem): number {
	if (set.ranked) return i.rank;
	return i.hit ? -1 : 0;
}

/** The folders of `items`; a folder with only one folder in it reads as one path. */
function buildTree(set: FindingSet, items: FindingItem[]): Folder[] {
	const make = (key: string, segments: Segment[]): Folder => ({
		key,
		segments,
		part: set.parts.get(key) ?? null,
		folders: [],
		items: [],
		own: null,
		all: [],
		at: 0,
		rank: 0
	});
	const index = new Map<string, Folder>();
	const root = make('', []);
	const reach = (path: Segment[]): Folder => {
		let at = root;
		path.forEach((segment, n) => {
			const key = pathKey(path.slice(0, n + 1));
			let next = index.get(key);
			if (!next) {
				next = make(key, [segment]);
				index.set(key, next);
				at.folders.push(next);
			}
			at = next;
		});
		return at;
	};
	const holders = new Set(
		items.flatMap((i) => i.path.map((_, n) => pathKey(i.path.slice(0, n + 1))))
	);
	for (const i of items) {
		const inner = i.key === undefined ? null : [...i.path, { key: i.key, label: i.name }];
		if (inner && holders.has(pathKey(inner))) reach(inner).own = i;
		else reach(i.path).items.push(i);
	}
	const finish = (folder: Folder): Folder => {
		let f = folder;
		while (!f.part && !f.own && !f.items.length && f.folders.length === 1 && !f.folders[0].own) {
			const only = f.folders[0];
			if (only.part) break;
			f = { ...only, segments: [...f.segments, ...only.segments] };
		}
		const folders = f.folders.map(finish);
		const all = [...(f.own ? [f.own] : []), ...f.items, ...folders.flatMap((x) => x.all)];
		const hit = all.some((i) => i.hit);
		return {
			...f,
			folders,
			all,
			at: first(all),
			rank: hit ? -1 : all.every((i) => i.cause) ? 1 : 0
		};
	};
	const roots = root.folders.map(finish);
	const loose = root.items.map(
		(i): Folder => ({
			...make(`item:${i.id}`, []),
			own: i,
			all: [i],
			at: i.at,
			rank: itemRank(set, i)
		})
	);
	return [...roots, ...loose].sort((a, b) => a.rank - b.rank || a.at - b.at);
}

/** The findings that pass the scope, kind and filter. */
export function shownItems(set: FindingSet, state: ListState): FindingItem[] {
	const query = state.query.trim().toLowerCase();
	return scopedItems(set, state).filter(
		(i) => (!state.kind || i.kinds.includes(state.kind)) && (!query || i.text.includes(query))
	);
}

function scopedItems(set: FindingSet, state: ListState): FindingItem[] {
	return state.scope === 'all' || !set.others
		? set.items
		: set.items.filter((i) => i.scope !== 'other');
}

/** Findings as the view counts them: the list shows one row for the same thing in several places. */
export function once(items: FindingItem[], view: FindingView): FindingItem[] {
	if (view === 'tree') return items;
	const seen = new Set<string>();
	return items.filter((i) => {
		if (i.same === undefined) return true;
		if (seen.has(i.same)) return false;
		seen.add(i.same);
		return true;
	});
}

/** The kinds worth a filter: present, at most four, and more than one way to split the list. */
export function kindCounts(
	set: FindingSet,
	state: ListState
): (FindingSet['kinds'][number] & { count: number })[] {
	const items = once(scopedItems(set, state), state.view);
	const kinds = set.kinds
		.map((k) => ({ ...k, count: items.filter((i) => i.kinds.includes(k.id)).length }))
		.filter((k) => k.count > 0);
	if (kinds.length === 1 && kinds[0].count === items.length) return [];
	return kinds.slice(0, 5);
}

export function listRows(set: FindingSet, state: ListState): { rows: Row[]; order: FindingItem[] } {
	const items = shownItems(set, state);
	const narrowed = state.query.trim() !== '' || state.kind !== '';
	const tree = state.view === 'tree';
	const rows: Row[] = [];
	const order: FindingItem[] = [];

	const addItem = (item: FindingItem, depth: number, lead = '', open?: boolean) => {
		order.push(item);
		rows.push({ type: 'item', key: `item:${item.id}`, depth, item, lead, open });
	};
	const addMore = (list: string, hidden: number, shown: number, depth: number) => {
		if (hidden <= 0) return;
		rows.push({
			type: 'more',
			key: `more:${list}`,
			depth,
			count: hidden,
			list,
			next: shown + STEP
		});
	};

	// `tagged`: a folder above already names the cause. `at`: its place among its siblings.
	const walk = (f: Folder, depth: number, tagged: boolean, at: number, group: string) => {
		const { own } = f;
		if (own && !f.items.length && !f.folders.length) return addItem(own, depth);
		const names = f.segments.map((s) => s.label);
		if (set.inline && !own && !f.folders.length && f.items.length === 1) {
			return addItem(f.items[0], depth, `${names.join('\\')}\\`);
		}
		const cause =
			f.all[0].cause && f.all.every((i) => i.cause === f.all[0].cause) ? f.all[0].cause : '';
		const key = `folder:${group}:${f.key}`;
		// A known cause starts closed unless it comes first or something asks for it.
		const open = state.open[key] ?? (narrowed || !!own || tagged || !cause || at === 0);
		if (own) {
			order.push(own);
			rows.push({ type: 'item', key, depth, item: own, lead: '', open });
		} else {
			rows.push({
				type: 'folder',
				key,
				depth,
				lead: names.length > 1 ? `${names.slice(0, -1).join('\\')}\\` : '',
				label: names[names.length - 1],
				part: f.part,
				open,
				count: f.part && open ? null : f.all.length,
				tag: f.part?.tag ?? (tagged ? '' : cause),
				end: open || f.part ? '' : f.all.reduce((a, b) => (b.at < a.at ? b : a)).end,
				hit: f.all.some((i) => i.hit || (set.ranked && i.tone === 'hit')),
				dim: f.all.every((i) => i.dim)
			});
		}
		if (!open) return;
		const inside = [
			...f.items.map((item) => ({ item, folder: null, rank: itemRank(set, item), at: item.at })),
			...f.folders.map((folder) => ({
				item: null,
				folder,
				rank: set.ranked ? Number.MAX_SAFE_INTEGER : folder.rank,
				at: folder.at
			}))
		].sort((a, b) => a.rank - b.rank || a.at - b.at);
		const shown = cut(inside, state.more[key] ?? PER_FOLDER);
		shown.forEach((x, n) => {
			if (x.item) addItem(x.item, depth + 1);
			else walk(x.folder, depth + 1, tagged || !!cause, at + n, group);
		});
		addMore(key, inside.length - shown.length, shown.length, depth + 1);
	};

	const addTree = (list: FindingItem[], depth: number, group: string) => {
		const roots = buildTree(set, list);
		const key = `roots:${group}`;
		const shown = cut(roots, state.more[key] ?? ROOTS);
		shown.forEach((f, n) => walk(f, depth, false, n, group));
		addMore(key, roots.length - shown.length, shown.length, depth);
	};
	const compare = (a: FindingItem, b: FindingItem) => {
		if (!state.sort) return a.rank - b.rank || a.at - b.at;
		const [x, y] = [a.sort[state.sort] ?? '', b.sort[state.sort] ?? ''];
		const by = x < y ? -1 : x > y ? 1 : 0;
		return by ? (state.desc ? -by : by) : a.at - b.at;
	};
	const addList = (list: FindingItem[], depth: number, group: string) => {
		const key = `list:${group}`;
		const sorted = once(list.toSorted(compare), 'list');
		const shown = cut(sorted, state.more[key] ?? PER_LIST);
		shown.forEach((i) => addItem(i, depth));
		addMore(key, sorted.length - shown.length, shown.length, depth);
	};
	const add = tree ? addTree : addList;

	// What the sample did comes first; everything else is one line each.
	const isMain = (i: FindingItem) =>
		!!i.hit || (i.scope === 'sample' && !(i.cause && (!tree || i.folded)));
	const main = items.filter(isMain);
	const groups = new Map<string, FindingItem[]>();
	for (const i of items) {
		if (isMain(i)) continue;
		const key =
			i.scope === 'sandbox'
				? 'sandbox'
				: i.scope === 'other'
					? `process:${i.actor?.pid || i.actor?.name || ''}`
					: `cause:${i.cause}`;
		const list = groups.get(key);
		if (list) list.push(i);
		else groups.set(key, [i]);
	}
	// A rule match in another process stands above the sample's own tree.
	const outside = tree ? main.filter((i) => i.scope !== 'sample') : [];
	for (const i of outside) addItem(i, 0, `${i.path.map((s) => s.label).join('\\')}\\`);
	const own = main.filter((i) => !outside.includes(i));
	if (own.length) add(own, 0, '');

	const weight = (key: string) => (key === 'sandbox' ? 2 : key.startsWith('cause:') ? 0 : 1);
	const sorted = [...groups].sort(
		([a, x], [b, y]) => weight(a) - weight(b) || y.length - x.length || first(x) - first(y)
	);
	const visible = cut(sorted, state.more.groups ?? GROUPS);
	visible.forEach(([key, list], n) => {
		const open = state.open[key] ?? (narrowed || (main.length === 0 && n === 0));
		const process = list[0].scope === 'other';
		rows.push({
			type: 'group',
			key,
			depth: 0,
			label: process
				? (list[0].actor?.name ?? 'Unknown process')
				: list[0].scope === 'sandbox'
					? 'Sandbox'
					: list[0].cause!,
			actor: process ? (list[0].actor ?? null) : null,
			count: once(list, state.view).length,
			open,
			first: n === 0 && main.length > 0
		});
		if (open) add(list, 1, key);
	});
	addMore('groups', sorted.length - visible.length, visible.length, 0);
	return { rows, order: unique(order) };
}
