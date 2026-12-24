import { SvelteMap } from 'svelte/reactivity';
import type { Section } from '#lib/api/types.ts';

/** Fetches the full top-level sections `ids` of the report keyed `key` (its `pluginKey`). */
export type FetchSections = (key: string, ids: string[]) => Promise<Section[]>;

/** A requested section: loading while both are null. */
export interface LoadedSection {
	section: Section | null;
	error: string | null;
}

/** How long requests gather before they go out, so sections that come into view together share one. */
const BATCH_MS = 40;

/**
 * Loads the full content of top-level sections that an outline report left
 * blocks out of, on request, with one request per plugin for the sections
 * requested together. A section loads once; a failed one loads again when
 * requested again.
 */
export class SectionLoader {
	#fetch: FetchSections;
	#entries = new SvelteMap<string, LoadedSection>();
	// Not state: requests waiting for the next flush, never rendered.
	// eslint-disable-next-line svelte/prefer-svelte-reactivity
	#pending = new Map<string, string[]>();
	#timer: ReturnType<typeof setTimeout> | null = null;

	constructor(fetch: FetchSections) {
		this.#fetch = fetch;
	}

	/** Section `id` of plugin `pluginName`, once requested. */
	get(pluginName: string, id: string): LoadedSection | undefined {
		return this.#entries.get(`${pluginName}\n${id}`);
	}

	request(pluginName: string, id: string): void {
		const key = `${pluginName}\n${id}`;
		const entry = this.#entries.get(key);
		if (entry && !entry.error) return;
		this.#entries.set(key, { section: null, error: null });
		const ids = this.#pending.get(pluginName);
		if (ids) ids.push(id);
		else this.#pending.set(pluginName, [id]);
		if (this.#timer === null) this.#timer = setTimeout(() => this.#flush(), BATCH_MS);
	}

	#flush(): void {
		this.#timer = null;
		for (const [pluginName, ids] of this.#pending) {
			const settle = (id: string, entry: LoadedSection) =>
				this.#entries.set(`${pluginName}\n${id}`, entry);
			this.#fetch(pluginName, ids)
				.then((sections) => {
					for (const id of ids) {
						const section = sections.find((s) => s.id === id) ?? null;
						settle(id, { section, error: section ? null : 'missing from the report' });
					}
				})
				.catch((err: unknown) => {
					const error = err instanceof Error ? err.message : 'request failed';
					for (const id of ids) settle(id, { section: null, error });
				});
		}
		this.#pending.clear();
	}
}
