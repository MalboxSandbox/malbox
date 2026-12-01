import { advanceTrail, trailEntryFor, type TrailEntry } from './trail';

const RECENT_KEY = 'malbox:recent-searches';
const TRAIL_KEY = 'malbox:pivot-trail';
const RECENT_MAX = 8;

function read<T>(storage: Storage | undefined, key: string, fallback: T): T {
	try {
		const raw = storage?.getItem(key);
		return raw ? (JSON.parse(raw) as T) : fallback;
	} catch {
		return fallback;
	}
}

function write(storage: Storage | undefined, key: string, value: unknown) {
	try {
		storage?.setItem(key, JSON.stringify(value));
	} catch {
		// Storage full or disabled: history is a convenience, drop it.
	}
}

const local = typeof localStorage === 'undefined' ? undefined : localStorage;
const session = typeof sessionStorage === 'undefined' ? undefined : sessionStorage;

/** One recent search and when it was last run (ISO). */
export interface RecentSearch {
	q: string;
	at: string | null;
}

// Older versions stored bare strings; keep them, without a time.
function readRecent(): RecentSearch[] {
	const raw = read<unknown[]>(local, RECENT_KEY, []);
	if (!Array.isArray(raw)) return [];
	return raw.flatMap((r): RecentSearch[] => {
		if (typeof r === 'string') return [{ q: r, at: null }];
		if (r && typeof r === 'object' && typeof (r as RecentSearch).q === 'string') {
			const at = (r as RecentSearch).at;
			return [{ q: (r as RecentSearch).q, at: typeof at === 'string' ? at : null }];
		}
		return [];
	});
}

let recent = $state<RecentSearch[]>(readRecent());
let trail = $state<TrailEntry[]>(read(session, TRAIL_KEY, []));

/** Searches the user ran, newest first (kept in local storage). */
export const recentSearches = {
	/** The queries alone. */
	get items(): string[] {
		return recent.map((r) => r.q);
	},
	/** The queries with when each was last run. */
	get entries(): RecentSearch[] {
		return recent;
	},
	add(q: string) {
		const t = q.trim();
		if (!t) return;
		// eslint-disable-next-line svelte/prefer-svelte-reactivity -- a timestamp, never mutated
		const entry = { q: t, at: new Date().toISOString() };
		recent = [entry, ...recent.filter((r) => r.q !== t)].slice(0, RECENT_MAX);
		write(local, RECENT_KEY, recent);
	},
	remove(q: string) {
		recent = recent.filter((r) => r.q !== q);
		write(local, RECENT_KEY, recent);
	}
};

/** Where the user pivoted from, for the current tab (kept in session storage). */
export const pivotTrail = {
	get items() {
		return trail;
	},
	visit(url: URL) {
		trail = advanceTrail(trail, trailEntryFor(url));
		write(session, TRAIL_KEY, trail);
	}
};
