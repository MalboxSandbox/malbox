import { SvelteSet } from 'svelte/reactivity';
import type { ProcessGraph, ProcessNode } from '#lib/report/processes.ts';
import {
	ancestors,
	disclose,
	MORE_STEP,
	parentOf,
	relate,
	reveal,
	type Disclosure
} from '#lib/report/processLayout.ts';

/** Time between two steps of the replay. */
const STEP_MS = 1000;

/** Everything a search looks at, in lower case. */
function searchText(n: ProcessNode): string {
	return [
		n.name,
		n.pid,
		n.command,
		n.path,
		...n.tags,
		...n.findings.flatMap((f) => [f.label, f.target, f.technique])
	]
		.filter(Boolean)
		.join(' ')
		.toLowerCase();
}

/**
 * The state the views, the sidebar and the replay bar of one process tree
 * share: the selection, what is folded, stacked and searched for, and how far
 * the replay is.
 */
export class ProcessExplorer {
	#graph: () => ProcessGraph;
	readonly graph = $derived.by(() => this.#graph());
	readonly relations = $derived.by(() => relate(this.graph));

	#selected = $state<string | null>(null);
	query = $state('');
	#disclosure = $state.raw<Disclosure>({ more: {}, unstacked: {} });
	/** Collapsed processes of the tree view. */
	closed = $state.raw<Record<string, boolean>>({});
	/** Folded sidebar sections by title, kept while the selection moves. Details starts folded. */
	readonly folded = new SvelteSet<string>(['Details']);
	/** Seconds into the run; null shows all of it. */
	#time = $state<number | null>(null);
	playing = $state(false);
	/** The node the last replay step was about; `n` tells two steps on one node apart. */
	pulse = $state.raw<{ id: string; n: number } | null>(null);
	#timer: ReturnType<typeof setInterval> | null = null;

	constructor(graph: () => ProcessGraph) {
		this.#graph = graph;
	}

	/** The selected node, the sample (or the first process) until one is picked. */
	readonly selected = $derived.by(() => {
		const { byId, roots } = this.relations;
		if (this.#selected !== null && byId.has(this.#selected)) return this.#selected;
		return this.graph.nodes.find((n) => n.sample)?.id ?? roots[0] ?? null;
	});
	readonly node = $derived.by(() =>
		this.selected === null ? null : (this.relations.byId.get(this.selected) ?? null)
	);
	/** The selected node and everything it came from. */
	readonly chain = $derived.by(
		() =>
			// eslint-disable-next-line svelte/prefer-svelte-reactivity -- rebuilt whole, never mutated after
			new Set(
				this.selected === null ? [] : [this.selected, ...ancestors(this.relations, this.selected)]
			)
	);

	readonly #search = $derived(this.query.trim().toLowerCase());
	// eslint-disable-next-line svelte/prefer-svelte-reactivity -- rebuilt whole, never mutated after
	#texts = $derived.by(() => new Map(this.graph.nodes.map((n) => [n.id, searchText(n)])));
	/** Nodes the search finds; null without a search. */
	readonly hits = $derived.by(() =>
		this.#search
			? // eslint-disable-next-line svelte/prefer-svelte-reactivity -- rebuilt whole, never mutated after
				new Set(
					this.graph.nodes
						.filter((n) => this.#texts.get(n.id)!.includes(this.#search))
						.map((n) => n.id)
				)
			: null
	);
	readonly shown = $derived.by(() => {
		const hits = this.hits;
		return disclose(this.relations, this.#disclosure, hits ? (id) => hits.has(id) : null);
	});
	/** Grey only means something next to processes that did more. */
	readonly greyQuiet = $derived.by(() => this.graph.nodes.some((n) => n.findings.length > 0));

	/** Every process the node stands for: more than one for a stack. */
	peers(id: string): string[] {
		return this.shown.peers.get(id) ?? [id];
	}

	select(id: string): void {
		if (!this.relations.byId.has(id)) return;
		this.#selected = id;
		this.#disclosure = reveal(this.relations, this.#disclosure, id);
		const above = ancestors(this.relations, id).filter((p) => this.closed[p]);
		if (above.length) {
			this.closed = { ...this.closed, ...Object.fromEntries(above.map((p) => [p, false])) };
		}
	}

	/** Folds or unfolds a process in the tree; a selection inside moves up to it. */
	toggle(id: string): void {
		const close = !this.closed[id];
		if (close && this.selected !== id && this.chain.has(id)) this.#selected = id;
		this.closed = { ...this.closed, [id]: close };
	}

	collapseAll(): void {
		const { children, inEdge } = this.relations;
		const inner = [...children.keys()].filter((id) => inEdge.has(id));
		// The outermost collapsed process above the selection takes it over.
		const top = [...this.chain].filter((id) => inner.includes(id)).at(-1);
		if (top !== undefined) this.#selected = top;
		this.closed = Object.fromEntries(inner.map((id) => [id, true]));
	}

	expandAll(): void {
		this.closed = {};
	}

	unstacked(first: string): boolean {
		return !!this.#disclosure.unstacked[first];
	}

	/** Opens or closes a stack of identical processes, given its first one. */
	toggleStack(first: string): void {
		const open = !this.unstacked(first);
		if (!open) {
			const inside = [...this.chain].some(
				(id) => id !== first && this.relations.stackOf.get(id) === first
			);
			if (inside) this.#selected = first;
		}
		this.#disclosure = {
			more: this.#disclosure.more,
			unstacked: { ...this.#disclosure.unstacked, [first]: open }
		};
	}

	/** Shows the next few quiet processes of each of `ids`. */
	showMore(ids: string[]): void {
		const more = { ...this.#disclosure.more };
		for (const id of ids) more[id] = (more[id] ?? 0) + MORE_STEP;
		this.#disclosure = { more, unstacked: this.#disclosure.unstacked };
	}

	parent(id: string): string | null {
		return parentOf(this.relations, id);
	}

	// ---- replay ----

	get time(): number {
		return this.#time ?? this.graph.end;
	}

	/** Moves the replay to a time without touching the selection. */
	seek(time: number): void {
		this.pause();
		this.#time = time >= this.graph.end ? null : time;
	}

	/** Whether the replay has not got to this time yet. */
	future(time: number | null): boolean {
		return this.#time !== null && time !== null && time > this.#time;
	}

	#step = $state<number | null>(null);
	/** The last event that has happened. */
	readonly event = $derived.by(() => {
		const { events } = this.graph;
		// Events can share a time, so stepping goes by position.
		if (this.#step !== null && events[this.#step]?.time === this.time) return events[this.#step];
		return events.findLast((e) => e.time <= this.time) ?? null;
	});

	#go(index: number): void {
		const event = this.graph.events[index];
		if (!event) return;
		this.#step = index;
		this.#time = event.time;
		// The replay leaves stacks and long lists closed: what stands for the node lights up.
		let id: string | null = event.node;
		while (id !== null && !this.shown.visible.has(id)) {
			id = this.shown.folded.get(id) ?? this.parent(id);
		}
		if (id === null) return;
		this.pulse = { id, n: (this.pulse?.n ?? 0) + 1 };
		this.select(id);
	}

	#index(): number {
		return this.event ? this.graph.events.indexOf(this.event) : -1;
	}

	next(): void {
		this.pause();
		if (this.#index() < this.graph.events.length - 1) this.#go(this.#index() + 1);
	}

	previous(): void {
		this.pause();
		this.#go(Math.max(0, this.#index() - 1));
	}

	play(): void {
		if (this.playing) {
			this.pause();
			return;
		}
		const last = this.graph.events.length - 1;
		this.#go(this.#index() >= last ? 0 : this.#index() + 1);
		this.playing = true;
		this.#timer = setInterval(() => {
			if (this.#index() < last) this.#go(this.#index() + 1);
			else this.pause();
		}, STEP_MS);
	}

	pause(): void {
		if (this.#timer !== null) clearInterval(this.#timer);
		this.#timer = null;
		this.playing = false;
	}
}
