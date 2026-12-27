import type { FacetBucket, ResultHit } from '#lib/api/types.ts';
import { INDICATOR_CATEGORIES, kindCategory } from '#lib/indicators/kinds.ts';

/** An indicator reported in the same samples as the one being looked at. */
export interface RelatedIndicator {
	kind: string;
	value: string;
	/** Samples (or findings, when samples cannot be counted) reporting both. */
	count: number;
}

export interface RelationGroup {
	title: string;
	items: RelatedIndicator[];
}

/** What relation counts count. */
export type RelationUnit = 'sample' | 'finding';

/** Pseudo-kind for ATT&CK technique ids, which results carry as `ttps`. */
export const TTP_KIND = 'ttp';

/** Indicators listed per group. */
export const RELATIONS_PER_GROUP = 8;

const keyOf = (kind: string, value: string) => `${kind}|${value.toLowerCase()}`;

/**
 * Indicators (and ATT&CK techniques) reported alongside `self`, grouped like
 * the report's indicators and ordered by how many samples (or findings) they
 * share; equal counts take turns between kinds, so one kind with many values
 * (IP addresses, imports) does not hide the others. Kinds in `facets` take
 * their counts from there, over every matching sample; the other kinds
 * (techniques, custom kinds, fields whose facets could
 * not be read) are counted in `hits`, which carry each finding's first
 * indicators only.
 */
export function relatedIndicators(
	facets: Readonly<Record<string, FacetBucket[]>>,
	hits: ResultHit[],
	self: { kind: string; value: string },
	unit: RelationUnit,
	perGroup = RELATIONS_PER_GROUP
): RelationGroup[] {
	const selfKey = keyOf(self.kind, self.value);
	const all: RelatedIndicator[] = [];
	for (const [kind, buckets] of Object.entries(facets)) {
		for (const b of buckets) {
			if (keyOf(kind, b.value) !== selfKey) all.push({ kind, value: b.value, count: b.count });
		}
	}

	const counted = new Map<string, { kind: string; value: string; in: Set<string | number> }>();
	const note = (kind: string, value: string, hit: ResultHit) => {
		const key = keyOf(kind, value);
		if (key === selfKey) return;
		const by = unit === 'sample' ? hit.sha256 : hit.id;
		const e = counted.get(key);
		if (e) e.in.add(by);
		else counted.set(key, { kind, value, in: new Set([by]) });
	};
	for (const hit of hits) {
		for (const ind of hit.indicators) {
			if (!Object.hasOwn(facets, ind.kind)) note(ind.kind, ind.value, hit);
		}
		for (const t of hit.ttps) note(TTP_KIND, t, hit);
	}
	for (const e of counted.values()) all.push({ kind: e.kind, value: e.value, count: e.in.size });

	const out: RelationGroup[] = [];
	for (const c of INDICATOR_CATEGORIES) {
		const items = all.filter(
			(i) => (i.kind === TTP_KIND ? 'detection' : kindCategory(i.kind)) === c.key
		);
		if (items.length === 0) continue;
		items.sort(
			(a, z) => z.count - a.count || a.kind.localeCompare(z.kind) || a.value.localeCompare(z.value)
		);
		// `turn`: rank among the items of the same kind and count.
		const ranked: { item: RelatedIndicator; turn: number }[] = [];
		for (const item of items) {
			const prev = ranked.at(-1);
			const same = prev && prev.item.kind === item.kind && prev.item.count === item.count;
			ranked.push({ item, turn: same ? prev.turn + 1 : 0 });
		}
		ranked.sort(
			(a, z) =>
				z.item.count - a.item.count ||
				a.turn - z.turn ||
				a.item.kind.localeCompare(z.item.kind) ||
				a.item.value.localeCompare(z.item.value)
		);
		out.push({ title: c.label, items: ranked.slice(0, perGroup).map((r) => r.item) });
	}
	return out;
}
