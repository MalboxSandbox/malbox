import { getContext, setContext } from 'svelte';
import { SvelteMap } from 'svelte/reactivity';
import type {
	FindingItem,
	FindingSet,
	FindingSetId,
	FindingView
} from '#lib/report/findings/item.ts';
import type { ListState } from '#lib/report/findings/rows.ts';
import type { SectionLoader } from '#lib/report/sectionLoader.svelte.ts';

/** What the user did with one finding component: view, filters, open rows and the selection. */
export class FindingState implements ListState {
	view = $state<FindingView>('tree');
	scope = $state<'sample' | 'all'>('sample');
	query = $state('');
	kind = $state('');
	open = $state<Record<string, boolean>>({});
	more = $state<Record<string, number>>({});
	sort = $state('');
	desc = $state(false);
	/** Id of the finding shown beside the list; undefined follows the first one, null is closed. */
	selected = $state<string | null | undefined>(undefined);

	constructor(set: Pick<FindingSet, 'views' | 'flat'>) {
		this.view = set.views[0];
		// A flat list says it all in its row, so its details open on request.
		if (set.flat) this.selected = null;
	}

	/** Shows other findings: rows opened by hand and the selection were about the old ones. */
	narrow(change: Partial<Pick<ListState, 'scope' | 'kind' | 'query'>>): void {
		Object.assign(this, change);
		this.open = {};
		this.more = {};
		if (this.selected !== null) this.selected = undefined;
	}

	/** Sorts by a column: up, then down, then back to the list's own order. */
	sortBy(column: string): void {
		if (this.sort !== column) {
			this.sort = column;
			this.desc = false;
		} else if (this.desc) {
			this.sort = '';
			this.desc = false;
		} else {
			this.desc = true;
		}
	}
}

/** The finding components of a tab, so that one can open a finding in another. */
export class FindingLinks {
	#requested = new SvelteMap<FindingSetId, string>();
	#shown = new SvelteMap<FindingSetId, FindingItem[]>();
	readonly loader: () => SectionLoader;
	/** PIDs of the sample and what it started; empty when unknown. */
	readonly sample: () => ReadonlySet<string>;

	constructor(loader: () => SectionLoader, sample: () => ReadonlySet<string>) {
		this.loader = loader;
		this.sample = sample;
	}

	/** A component on the tab shows `set`; returns how to take it back. */
	register(set: FindingSet): () => void {
		this.#shown.set(set.id, set.items);
		return () => {
			if (this.#shown.get(set.id) === set.items) this.#shown.delete(set.id);
		};
	}

	/**
	 * The finding of `set` that `key` names, if a component shows it: its id,
	 * what its row copies, or one word of that (a host, an address).
	 */
	find(set: FindingSetId, key: string): FindingItem | undefined {
		const want = key.toLowerCase();
		return this.#shown
			.get(set)
			?.find(
				(i) =>
					i.id.toLowerCase() === want ||
					i.copy.toLowerCase() === want ||
					i.copy.toLowerCase().split(' ').includes(want)
			);
	}

	/** Asks component `set` to select `item` and come into view. */
	show(set: FindingSetId, item: string): void {
		this.#requested.set(set, item);
	}

	requested(set: FindingSetId): string | undefined {
		return this.#requested.get(set);
	}

	done(set: FindingSetId): void {
		this.#requested.delete(set);
	}
}

const KEY = Symbol('findings');

export function setFindingLinks(links: FindingLinks): void {
	setContext(KEY, links);
}

export function getFindingLinks(): FindingLinks | undefined {
	return getContext<FindingLinks | undefined>(KEY);
}
