import { kindLabel } from '#lib/indicators/kinds.ts';

/** One step of a pivot: a search, a sample or an indicator page. */
export interface TrailEntry {
	key: string;
	kind: 'search' | 'sample' | 'indicator';
	/** Small label before the value: "Search", "Sample", or the indicator kind. */
	tag: string;
	label: string;
	href: string;
}

export const TRAIL_MAX = 6;

/** The trail step a URL stands for, or null for pages that are not pivots. */
export function trailEntryFor(url: URL): TrailEntry | null {
	const parts = url.pathname.split('/').filter(Boolean);
	if (parts[0] === 'search') {
		const q = url.searchParams.get('q')?.trim() ?? '';
		const filters = url.searchParams.getAll('f').length;
		if (!q && filters === 0) return null;
		const href = `/search${url.search}`;
		return { key: `search:${href}`, kind: 'search', tag: 'Search', label: q || 'Filters', href };
	}
	if (parts[0] === 'samples' && parts[1]) {
		const sha = decodeURIComponent(parts[1]).toLowerCase();
		const label = sha.length > 16 ? `${sha.slice(0, 8)}…${sha.slice(-6)}` : sha;
		return { key: `sample:${sha}`, kind: 'sample', tag: 'Sample', label, href: `/samples/${sha}` };
	}
	if (parts[0] === 'indicators' && parts[1] && parts[2]) {
		const kind = decodeURIComponent(parts[1]);
		const value = decodeURIComponent(parts.slice(2).join('/'));
		return {
			key: `indicator:${kind}|${value.toLowerCase()}`,
			kind: 'indicator',
			tag: kindLabel(kind),
			label: value,
			href: url.pathname
		};
	}
	return null;
}

/**
 * The trail after visiting `entry`: a search starts a new trail, revisiting a
 * step cuts the trail back to it, any other pivot is appended, and leaving the
 * pivot pages (entry null) clears it.
 */
export function advanceTrail(trail: TrailEntry[], entry: TrailEntry | null): TrailEntry[] {
	if (!entry) return [];
	if (entry.kind === 'search') return [entry];
	const at = trail.findIndex((e) => e.key === entry.key);
	if (at >= 0) return [...trail.slice(0, at), entry];
	return [...trail, entry].slice(-TRAIL_MAX);
}
