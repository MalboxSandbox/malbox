import {
	behaviours,
	severityRank,
	type ProcessEdge,
	type ProcessGraph,
	type ProcessNode
} from './processes.ts';

/**
 * Where the nodes of a process graph go in the three views (graph, tree,
 * list), and which of them show. Pure: the component feeds in its state and
 * draws the result, so the same elements can travel between the views.
 */

export type ProcessViewMode = 'tree' | 'list' | 'graph';
export type ProcessSort = 'severity' | 'time' | 'name';

/** Quiet children shown per process, and how many "Show more" adds. */
export const QUIET_LIMIT = 4;
export const MORE_STEP = 4;

export const ROW_HEIGHT = 44;
const MORE_HEIGHT = 36;
const GAP = 10;
const COLUMN = 180;
const FIRST_COLUMN = 92;
const LAST_COLUMN = 160;
/** Tallest run of children a parent is centred on. */
const CENTRE_SPAN = 400;
const PAD_TOP = 24;
const PAD_BOTTOM = 20;
export const TREE_TOP = 64;
export const LIST_TOP = 84;
const ROW_X = 34;
const TREE_STEP = 44;
/** Corner cut of the connectors. */
const CUT = 8;

export interface Point {
	x: number;
	y: number;
}
export interface Position extends Point {
	/** False for a node that waits behind another one (folded, stacked, or not shown yet). */
	visible: boolean;
}

export interface Relations {
	byId: Map<string, ProcessNode>;
	/** The one way into each node: the start, or failing that the first action on it. */
	inEdge: Map<string, ProcessEdge>;
	children: Map<string, string[]>;
	roots: string[];
	/** Members of each stack of identical siblings, by its first one. */
	stacks: Map<string, string[]>;
	/** The first one of the stack a node belongs to. */
	stackOf: Map<string, string>;
	/** Same for nodes that are alike in everything shown. */
	signature: Map<string, string>;
	/** Whether any process has a finding or did something to another node. */
	noted: boolean;
}

export function relate(graph: ProcessGraph): Relations {
	const byId = new Map(graph.nodes.map((n) => [n.id, n]));
	const inEdge = new Map<string, ProcessEdge>();
	for (const e of graph.edges) {
		if (!inEdge.has(e.to) || (e.action === null && inEdge.get(e.to)!.action !== null)) {
			inEdge.set(e.to, e);
		}
	}
	// Two processes that acted on each other would leave neither as a root: drop the later way in.
	for (const id of byId.keys()) {
		const seen = new Set([id]);
		let at = id;
		for (let e = inEdge.get(at); e; e = inEdge.get(at)) {
			if (seen.has(e.from)) {
				inEdge.delete(at);
				break;
			}
			seen.add(e.from);
			at = e.from;
		}
	}
	const children = new Map<string, string[]>();
	for (const e of graph.edges) {
		if (inEdge.get(e.to) !== e) continue;
		const list = children.get(e.from);
		if (list) list.push(e.to);
		else children.set(e.from, [e.to]);
	}
	const time = (id: string) => byId.get(id)!.time ?? Infinity;
	const byTime = (a: string, b: string) => (time(a) === time(b) ? 0 : time(a) - time(b));
	for (const list of children.values()) {
		list.sort((a, b) => Number(byId.get(a)!.quiet) - Number(byId.get(b)!.quiet) || byTime(a, b));
	}
	const roots = graph.nodes.filter((n) => !inEdge.has(n.id)).map((n) => n.id);

	const inAction = new Set<string>();
	for (const e of graph.edges) if (e.action !== null) inAction.add(e.from).add(e.to);
	const signature = new Map<string, string>();
	// Signatures are numbered, so a deep tree does not build ever longer strings.
	const numbers = new Map<string, number>();
	const sign = (id: string): string => {
		const known = signature.get(id);
		if (known !== undefined) return known;
		const n = byId.get(id)!;
		const text = inAction.has(id)
			? `one:${id}`
			: JSON.stringify([
					n.kind,
					n.name,
					n.command,
					n.path,
					n.severity,
					n.sample,
					n.tags,
					n.findings.map((f) => [f.label, f.target, f.technique]),
					(children.get(id) ?? []).map(sign).sort()
				]);
		if (!numbers.has(text)) numbers.set(text, numbers.size);
		const out = String(numbers.get(text));
		signature.set(id, out);
		return out;
	};
	const stacks = new Map<string, string[]>();
	const stackOf = new Map<string, string>();
	for (const list of children.values()) {
		const alike = new Map<string, string[]>();
		for (const id of list) {
			const s = sign(id);
			const group = alike.get(s);
			if (group) group.push(id);
			else alike.set(s, [id]);
		}
		for (const group of alike.values()) {
			if (group.length < 2) continue;
			stacks.set(group[0], group);
			for (const id of group) stackOf.set(id, group[0]);
		}
	}
	const noted = inAction.size > 0 || graph.nodes.some((n) => n.findings.length > 0);
	return { byId, inEdge, children, roots, stacks, stackOf, signature, noted };
}

/** The process a node came from, null for a root. */
export function parentOf(rel: Relations, id: string): string | null {
	return rel.inEdge.get(id)?.from ?? null;
}

/** The nodes above `id`, nearest first. */
export function ancestors(rel: Relations, id: string): string[] {
	const out: string[] = [];
	for (let p = parentOf(rel, id); p !== null; p = parentOf(rel, p)) out.push(p);
	return out;
}

export interface Disclosure {
	/** Quiet children shown beyond the first few, by process. */
	more: Record<string, number>;
	/** Stacks opened up, by their first node. */
	unstacked: Record<string, boolean>;
}

export interface Shown {
	visible: Set<string>;
	/** Children drawn under each drawn node. */
	children: Map<string, string[]>;
	/** How many children are left out behind "Show more". */
	more: Map<string, number>;
	/** Nodes folded into a stack, by the node that stands for it. */
	folded: Map<string, string>;
	/** Every process a drawn node stands for. */
	peers: Map<string, string[]>;
	/** Stacks currently closed, by their first node. */
	closedStacks: Set<string>;
}

/** What is drawn. `matches`, during a search, also brings up matching nodes that would be left out. */
export function disclose(
	rel: Relations,
	{ more, unstacked }: Disclosure,
	matches: ((id: string) => boolean) | null
): Shown {
	const kids = (id: string) => rel.children.get(id) ?? [];
	const wantedMemo = new Map<string, boolean>();
	const wanted = (id: string): boolean => {
		if (!matches) return false;
		let w = wantedMemo.get(id);
		if (w === undefined) {
			w = matches(id) || kids(id).some(wanted);
			wantedMemo.set(id, w);
		}
		return w;
	};
	// A search that finds only some of a stack opens it.
	const closedStacks = new Set<string>();
	for (const [first, members] of rel.stacks) {
		if (unstacked[first]) continue;
		const found = members.filter(wanted).length;
		if (found === 0 || found === members.length) closedStacks.add(first);
	}
	const shown: Shown = {
		visible: new Set(),
		children: new Map(),
		more: new Map(),
		folded: new Map(),
		peers: new Map(),
		closedStacks
	};
	const fold = (id: string, into: string) => {
		shown.folded.set(id, into);
		for (const k of kids(id)) fold(k, into);
	};
	const mark = (id: string, same: string[]) => {
		shown.visible.add(id);
		shown.peers.set(id, same);
		const all = kids(id).filter((k) => {
			const first = rel.stackOf.get(k);
			if (first !== undefined && first !== k && closedStacks.has(first)) {
				fold(k, first);
				return false;
			}
			return true;
		});
		const limit = QUIET_LIMIT + (more[id] ?? 0);
		let quiet = 0;
		const drawn = all.filter((k) => !rel.byId.get(k)!.quiet || quiet++ < limit || wanted(k));
		shown.children.set(id, drawn);
		if (drawn.length < all.length) shown.more.set(id, all.length - drawn.length);
		for (const k of drawn) {
			// Inside a stack, a child stands for the matching child of every member.
			const alike = (p: string) =>
				kids(p).filter((x) => rel.signature.get(x) === rel.signature.get(k));
			const closed = closedStacks.has(k);
			const first = rel.stackOf.get(k);
			const at = first !== undefined && !closed ? rel.stacks.get(first)!.indexOf(k) : -1;
			mark(
				k,
				closed
					? same.flatMap(alike)
					: same.length < 2
						? [k]
						: at < 0
							? same.flatMap(alike)
							: same.map((p) => alike(p)[at]).filter((x) => x !== undefined)
			);
		}
	};
	for (const id of rel.roots) mark(id, [id]);
	return shown;
}

/** The disclosure state that also shows `id`, opening stacks and lists above it as needed. */
export function reveal(rel: Relations, state: Disclosure, id: string): Disclosure {
	const more = { ...state.more };
	const unstacked = { ...state.unstacked };
	for (const at of [id, ...ancestors(rel, id)]) {
		const first = rel.stackOf.get(at);
		if (first !== undefined && first !== at) unstacked[first] = true;
		const parent = parentOf(rel, at);
		if (parent === null) continue;
		const quiet = (rel.children.get(parent) ?? []).filter((x) => rel.byId.get(x)!.quiet);
		const i = quiet.indexOf(at);
		if (i >= QUIET_LIMIT + (more[parent] ?? 0)) more[parent] = i + 1 - QUIET_LIMIT;
	}
	return { more, unstacked };
}

export interface Layout {
	at: Map<string, Position>;
	/** Drawn nodes in reading order, for the keyboard and the entry animation. */
	order: string[];
	/** Where the "Show more" of a process goes; the list has a single one under `''`. */
	more: Map<string, Point>;
	width: number;
	height: number;
}

export interface GraphLayout extends Layout {
	column: Map<string, number>;
}

/** Columns by generation; a parent is level with the middle of its children that have something to say. */
export function graphLayout(rel: Relations, shown: Shown): GraphLayout {
	const at = new Map<string, Position>();
	const column = new Map<string, number>();
	const more = new Map<string, Point>();
	const offsets = new Map<string, { id: string | null; offset: number }[]>();

	/** Room a node and all under it need above and below its own line. */
	const measure = (id: string): [number, number] => {
		const n = rel.byId.get(id)!;
		const own: [number, number] = [
			22,
			n.sample || n.tags.length || n.protocol || n.contact || behaviours(n.findings).length
				? 72
				: 48
		];
		const items: { id: string | null; room: [number, number]; offset: number }[] = (
			shown.children.get(id) ?? []
		).map((k) => ({ id: k, room: measure(k), offset: 0 }));
		if (shown.more.has(id)) items.push({ id: null, room: [12, 12], offset: 0 });
		if (!items.length) {
			offsets.set(id, []);
			return own;
		}
		let bottom = 0;
		items.forEach((item, i) => {
			item.offset = i ? bottom + GAP + item.room[0] : 0;
			bottom = item.offset + item.room[1];
		});
		// Without anything of note there is nothing to be level with but the children themselves.
		const loud = items.filter(
			(item) => item.id !== null && (!rel.noted || !rel.byId.get(item.id)!.quiet)
		);
		const [first, last] = [loud[0]?.offset ?? 0, loud.at(-1)?.offset ?? 0];
		// Level with the first of a long run, so there is something to see next to the parent.
		const middle = last - first > CENTRE_SPAN ? first : Math.round((first + last) / 2);
		offsets.set(
			id,
			items.map((item) => ({ id: item.id, offset: item.offset - middle }))
		);
		return [Math.max(own[0], items[0].room[0] + middle), Math.max(own[1], bottom - middle)];
	};
	const columnX = (c: number) => FIRST_COLUMN + c * COLUMN;
	let last = 0;
	const place = (id: string, c: number, y: number) => {
		at.set(id, { x: columnX(c), y, visible: true });
		column.set(id, c);
		last = Math.max(last, c);
		for (const item of offsets.get(id)!) {
			if (item.id !== null) place(item.id, c + 1, y + item.offset);
			else {
				more.set(id, { x: columnX(c + 1), y: y + item.offset });
				last = Math.max(last, c + 1);
			}
		}
	};
	let height = PAD_TOP;
	for (const id of rel.roots) {
		const [above, below] = measure(id);
		place(id, 0, height + above);
		height += above + below + GAP;
	}

	// What is not drawn waits where it will come from.
	const wait = (id: string, p: Point) => {
		if (at.has(id)) return;
		at.set(id, { x: p.x, y: p.y, visible: false });
		for (const k of rel.children.get(id) ?? []) wait(k, p);
	};
	for (const [id, p] of more)
		for (const k of rel.children.get(id) ?? []) if (!shown.folded.has(k)) wait(k, p);
	for (const [id, first] of shown.folded) wait(id, at.get(first)!);

	const order = [...shown.visible].sort(
		(a, b) => column.get(a)! - column.get(b)! || at.get(a)!.y - at.get(b)!.y
	);
	return {
		at,
		column,
		more,
		order,
		width: columnX(last) + LAST_COLUMN,
		height: height + PAD_BOTTOM - GAP
	};
}

/** Depth-first rows. `closed` holds the collapsed processes; `room` is how far right the names may indent. */
export function treeLayout(
	rel: Relations,
	shown: Shown,
	closed: Record<string, boolean>,
	width: number,
	room: number
): Layout {
	const at = new Map<string, Position>();
	const more = new Map<string, Point>();
	const order: string[] = [];
	let deepest = 0;
	const depthOf = (id: string, depth: number) => {
		deepest = Math.max(deepest, depth);
		for (const k of shown.children.get(id) ?? []) depthOf(k, depth + 1);
	};
	for (const id of rel.roots) depthOf(id, 0);
	const step = deepest ? Math.max(14, Math.min(TREE_STEP, room / deepest)) : TREE_STEP;

	let bottom = TREE_TOP;
	const walk = (id: string, depth: number, behind: Point | null) => {
		const p: Position = behind
			? { x: behind.x, y: behind.y, visible: false }
			: { x: ROW_X + depth * step, y: bottom + ROW_HEIGHT / 2, visible: true };
		if (!behind) {
			order.push(id);
			bottom += ROW_HEIGHT;
		}
		at.set(id, p);
		const next = behind ?? (closed[id] ? p : null);
		for (const k of shown.children.get(id) ?? []) walk(k, depth + 1, next);
		const rest = (rel.children.get(id) ?? []).filter(
			(k) => !shown.visible.has(k) && !shown.folded.has(k)
		);
		if (rest.length) {
			let spot = next;
			if (!spot) {
				spot = { x: ROW_X + (depth + 1) * step, y: bottom + MORE_HEIGHT / 2 };
				more.set(id, spot);
				bottom += MORE_HEIGHT;
			}
			for (const k of rest) walk(k, depth + 1, spot);
		}
		for (const k of rel.children.get(id) ?? []) {
			const first = shown.folded.get(k);
			if (first !== undefined && !at.has(k)) walk(k, depth + 1, at.get(first)!);
		}
	};
	for (const id of rel.roots) walk(id, 0, null);
	return { at, more, order, width, height: bottom + 16 };
}

/** Ranked rows, worst first unless told otherwise. */
export function listLayout(
	rel: Relations,
	shown: Shown,
	sort: ProcessSort,
	ascending: boolean,
	width: number
): Layout {
	const first = (n: ProcessNode) => n.time ?? -1;
	const rank = (n: ProcessNode) => (n.quiet ? -1 : severityRank(n.severity));
	const reds = (n: ProcessNode) => n.findings.filter((f) => f.severity === 'malicious').length;
	const compare: Record<ProcessSort, (a: ProcessNode, b: ProcessNode) => number> = {
		severity: (a, b) =>
			rank(a) - rank(b) ||
			reds(a) - reds(b) ||
			a.findings.length - b.findings.length ||
			first(b) - first(a),
		time: (a, b) => first(a) - first(b),
		name: (a, b) => a.name.localeCompare(b.name) || first(a) - first(b)
	};
	const order = [...shown.visible]
		.map((id) => rel.byId.get(id)!)
		.sort((a, b) => (ascending ? 1 : -1) * compare[sort](a, b))
		.map((n) => n.id);
	const at = new Map<string, Position>();
	let bottom = LIST_TOP;
	for (const id of order) {
		at.set(id, { x: ROW_X, y: bottom + ROW_HEIGHT / 2, visible: true });
		bottom += ROW_HEIGHT;
	}
	const more = new Map<string, Point>();
	const rest = [...rel.byId.keys()].filter((id) => !at.has(id) && !shown.folded.has(id));
	if (rest.length) {
		const p = { x: ROW_X, y: bottom + MORE_HEIGHT / 2 };
		more.set('', p);
		bottom += MORE_HEIGHT;
		for (const id of rest) at.set(id, { ...p, visible: false });
	}
	for (const [id, into] of shown.folded) at.set(id, { ...at.get(into)!, visible: false });
	return { at, more, order, width, height: bottom + 16 };
}

export interface Line {
	/** The main stroke. */
	d: string;
	/** The dashed last part of a tree connector that is an action. */
	stub: string;
	/** The arrowhead of an action. */
	head: string;
	/** Where the icon of an action goes, in the graph. */
	icon: Point | null;
}

/** Half the width and height of a node's shape in the graph and in rows. */
const GRAPH_HALF = { x: 19, y: 22 };
const ROW_HALF = { x: 12, y: 14 };
/** Room the back plates of a stack take on the right. */
const PLATES = 10;
/** Down to here a line can leave from the side of a shape without a bend. */
const LEVEL = 10;

/**
 * `start` is a parent and its child, `action` what one node did to another with
 * an icon on the line, `contact` an ordinary connection: an arrow without one.
 */
export type LineKind = 'start' | 'action' | 'contact';

export function graphLine(a: Point, b: Point, kind: LineKind, stacked: boolean): Line {
	const action = kind !== 'start';
	const right = a.x + GRAPH_HALF.x + 4 + (stacked ? PLATES : 0);
	const tail = action ? 11 : 4;
	const down = b.y > a.y ? 1 : -1;
	if (b.x <= a.x) {
		// Back to an earlier column, or down its own: around the left of the shapes.
		const gutter = a.x - 62;
		const from = a.x - GRAPH_HALF.x - 4;
		const same = b.x === a.x;
		const end = same ? b.x - GRAPH_HALF.x - tail : b.x + GRAPH_HALF.x + tail;
		const turn = same ? 1 : -1;
		const tip = same ? b.x - GRAPH_HALF.x - 4.5 : b.x + GRAPH_HALF.x + 4.5;
		return {
			d: `M${from} ${a.y}H${gutter + CUT}L${gutter} ${a.y + down * CUT}V${b.y - down * CUT}L${gutter + turn * CUT} ${b.y}H${end}`,
			stub: '',
			head: action ? `M${tip} ${b.y}l${-7 * turn} -4v8z` : '',
			icon: kind === 'action' ? { x: gutter, y: (a.y + b.y) / 2 } : null
		};
	}
	const end = b.x - GRAPH_HALF.x - tail;
	const middle = (a.x + b.x) / 2;
	const cut = Math.min(CUT, Math.abs(b.y - a.y) / 2);
	let d: string;
	if (a.y === b.y) d = `M${right} ${a.y}H${end}`;
	// Nearly level: the line leaves from the side of the shape rather than across it.
	else if (kind === 'action' && b.y < a.y + LEVEL && b.y > a.y - GRAPH_HALF.y - 4 - CUT) {
		d = `M${right} ${b.y}H${end}`;
	} else if (kind === 'action' && b.y < a.y) {
		d = `M${a.x} ${a.y - GRAPH_HALF.y - 4}V${b.y + CUT}L${a.x + CUT} ${b.y}H${end}`;
	} else {
		// Down, an action goes between the columns too: below a shape are its name and tags.
		d = `M${right} ${a.y}H${middle - cut}L${middle} ${a.y + down * cut}V${b.y - down * cut}L${middle + cut} ${b.y}H${end}`;
	}
	return {
		d,
		stub: '',
		head: action ? `M${b.x - GRAPH_HALF.x - 4.5} ${b.y}l-7 -4v8z` : '',
		// Clear of the name on the left, which can reach the bend.
		icon: kind === 'action' ? { x: b.y < a.y + LEVEL ? middle : middle + 20, y: b.y } : null
	};
}

export function graphMoreLine(a: Point, at: Point, stacked: boolean): string {
	const right = a.x + GRAPH_HALF.x + 4 + (stacked ? PLATES : 0);
	const middle = (a.x + at.x) / 2;
	const down = at.y > a.y ? 1 : -1;
	const bend =
		at.y === a.y
			? ''
			: `H${middle - CUT}L${middle} ${a.y + down * CUT}V${at.y - down * CUT}L${middle + CUT} ${at.y}`;
	return `M${right} ${a.y}${bend}H${at.x - 56}`;
}

export function treeLine(a: Point, b: Point, action: boolean): Line {
	const cut = Math.min(CUT, Math.max(2, b.x - a.x - ROW_HALF.x - 6));
	const trunk = `M${a.x} ${a.y + ROW_HALF.y + 4}V${b.y - cut}L${a.x + cut} ${b.y}`;
	return {
		d: action ? trunk : `${trunk}H${b.x - ROW_HALF.x - 4}`,
		stub: action ? `M${a.x + cut} ${b.y}H${b.x - ROW_HALF.x - 10}` : '',
		head: action ? `M${b.x - ROW_HALF.x - 4} ${b.y}l-6.5 -3.75v7.5z` : '',
		icon: null
	};
}

export function treeMoreLine(a: Point, at: Point): string {
	return `M${a.x} ${a.y + ROW_HALF.y + 4}V${at.y - CUT}L${a.x + CUT} ${at.y}H${at.x - 18}`;
}
