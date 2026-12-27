import type { Graph, Group } from './model.ts';

/**
 * Places the graph: the centre, a labelled pill per group on a spoke, and the
 * group's members on tight arcs behind it, facing away from its parent. Groups
 * of an expanded node point away from where that node came from. A group is
 * pushed out along its spoke until its pill and members clear everything placed
 * before it.
 */

export interface Point {
	x: number;
	y: number;
}

export interface PlacedPill extends Point {
	w: number;
	/** The count on the pill: `12` or `12 of 4,120`. */
	count: string;
}

export interface Edge {
	id: string;
	a: Point;
	b: Point;
	/** `spoke` from a parent to its group, `member` from a group to a member. */
	type: 'spoke' | 'member';
	group: string;
	member?: string;
}

export interface Placement {
	nodes: Map<string, Point>;
	pills: Map<string, PlacedPill>;
	edges: Edge[];
	bounds: { x: number; y: number; w: number; h: number };
}

/** Member spacing along an arc, and between arcs. */
const GAP = 36;
/** Pill to pill and pill to node clearance. */
const CLEAR = 10;
/** Node radius plus room for its name. */
const NODE_R = 18;

export const countText = (shown: number, total: number) =>
	total > shown ? `${shown} of ${total.toLocaleString('en-US')}` : total.toLocaleString('en-US');

/** A pill's width: 12 px text plus icon and padding. */
export const pillWidth = (label: string, count: string) =>
	Math.round((label.length + count.length) * 6.7 + 44);

const rad = (deg: number) => (deg * Math.PI) / 180;
const polar = (p: Point, deg: number, d: number): Point => ({
	x: p.x + Math.cos(rad(deg)) * d,
	y: p.y + Math.sin(rad(deg)) * d
});

/** Members on arcs behind a pill at `c`, facing `deg`. */
export function fan(
	c: Point,
	deg: number,
	ids: string[],
	r0: number,
	spread = 200
): Map<string, Point> {
	const out = new Map<string, Point>();
	let left = ids;
	let r = r0;
	while (left.length) {
		let cap = Math.max(1, Math.floor((rad(spread) * r) / GAP) + 1);
		// Share the rest between this arc and the next, by radius.
		if (left.length > cap)
			cap = Math.min(cap, Math.max(1, Math.round((left.length * r) / (2 * r + GAP))));
		const ring = left.slice(0, cap);
		left = left.slice(cap);
		const step = GAP / r;
		const a0 = rad(deg) - (step * (ring.length - 1)) / 2;
		ring.forEach((id, k) => {
			const a = a0 + k * step;
			out.set(id, { x: Math.round(c.x + Math.cos(a) * r), y: Math.round(c.y + Math.sin(a) * r) });
		});
		r += GAP;
	}
	return out;
}

/**
 * Places the visible groups. `shown(g)` gives the members drawn for a group (the
 * first few, after filters); a group whose parent is not placed is left out.
 */
export function place(graph: Graph, visible: Group[], shown: (g: Group) => string[]): Placement {
	const nodes = new Map<string, Point>([[graph.centre, { x: 0, y: 0 }]]);
	const pills = new Map<string, PlacedPill>();
	const edges: Edge[] = [];
	/** Where each placed node's link came from, to point its own groups away from it. */
	const from = new Map<string, Point>();

	const clashes = (p: Point, w: number) => {
		for (const o of pills.values())
			if (Math.abs(p.x - o.x) < (w + o.w) / 2 + CLEAR && Math.abs(p.y - o.y) < 24 + CLEAR)
				return true;
		for (const n of nodes.values())
			if (Math.abs(p.x - n.x) < w / 2 + NODE_R && Math.abs(p.y - n.y) < 12 + NODE_R) return true;
		return false;
	};
	/** Whether a member at `p` lands on a node or a pill already placed. */
	const crowds = (p: Point) => {
		for (const n of nodes.values()) if (Math.hypot(p.x - n.x, p.y - n.y) < GAP - 4) return true;
		for (const o of pills.values())
			if (Math.abs(p.x - o.x) < o.w / 2 + NODE_R && Math.abs(p.y - o.y) < 12 + NODE_R) return true;
		return false;
	};

	const put = (g: Group, parent: Point, deg: number, dist: number) => {
		const ids = shown(g);
		const count = countText(ids.length, g.total);
		const w = pillWidth(g.label, count);
		const r0 = Math.max(48, (w / 2) * Math.abs(Math.cos(rad(deg))) + 34);
		const at = (d: number) => {
			const c = polar(parent, deg, d);
			return { x: Math.round(c.x), y: Math.round(c.y) };
		};
		let d = dist;
		let c = at(d);
		let members = fan(c, deg, ids, r0);
		while (d < dist + 900 && (clashes(c, w) || [...members.values()].some(crowds))) {
			d += 8;
			c = at(d);
			members = fan(c, deg, ids, r0);
		}
		const pill = { ...c, w, count };
		pills.set(g.id, pill);
		edges.push({ id: `${g.id}#spoke`, a: parent, b: pill, type: 'spoke', group: g.id });
		for (const [id, p] of members) {
			nodes.set(id, p);
			from.set(id, pill);
			edges.push({ id: `${g.id}#${id}`, a: pill, b: p, type: 'member', group: g.id, member: id });
		}
	};

	// Around the centre: biggest groups first, spread evenly from the left, clockwise.
	const top = visible.filter((g) => g.parent === graph.centre);
	const order = [...top].sort((a, b) => b.members.length - a.members.length);
	const slot = new Map(order.map((g, i) => [g.id, i]));
	const spaced = [...top].sort((a, b) => slot.get(a.id)! - slot.get(b.id)!);
	const step = 360 / Math.max(spaced.length, 1);
	spaced.forEach((g, i) => put(g, nodes.get(graph.centre)!, 180 + i * step, 150));

	// Expanded nodes, in the order they were expanded: their groups face away from their link.
	let rest = visible.filter((g) => g.parent !== graph.centre);
	for (let pass = 0; rest.length && pass < 8; pass++) {
		const later: Group[] = [];
		const byParent = new Map<string, Group[]>();
		for (const g of rest) {
			if (nodes.has(g.parent)) byParent.set(g.parent, [...(byParent.get(g.parent) ?? []), g]);
			else later.push(g);
		}
		for (const [parent, gs] of byParent) {
			const p = nodes.get(parent)!;
			const o = from.get(parent) ?? { x: 0, y: 0 };
			const out = (Math.atan2(p.y - o.y, p.x - o.x) * 180) / Math.PI;
			// At most 160 degrees across, so no group points back at where the node came from.
			const spread = gs.length > 1 ? Math.min(48, 160 / (gs.length - 1)) : 0;
			gs.forEach((g, i) => put(g, p, out + (i - (gs.length - 1) / 2) * spread, 110));
		}
		if (later.length === rest.length) break;
		rest = later;
	}

	let [x0, y0, x1, y1] = [0, 0, 0, 0];
	for (const n of nodes.values()) {
		x0 = Math.min(x0, n.x - 90);
		x1 = Math.max(x1, n.x + 90);
		y0 = Math.min(y0, n.y - 30);
		y1 = Math.max(y1, n.y + 40);
	}
	for (const p of pills.values()) {
		x0 = Math.min(x0, p.x - p.w / 2 - 8);
		x1 = Math.max(x1, p.x + p.w / 2 + 8);
	}
	return { nodes, pills, edges, bounds: { x: x0, y: y0, w: x1 - x0, h: y1 - y0 } };
}
