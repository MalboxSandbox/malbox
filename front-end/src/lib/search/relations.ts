import type { ResultHit } from '#lib/api/types.ts';

/** An indicator seen in the same samples as the one being looked at. */
export interface RelatedIndicator {
	kind: string;
	value: string;
	/** Distinct samples it appears in, among the results read. */
	samples: number;
	/** Earliest result timestamp it appears in (ISO). */
	first: string;
}

export interface RelationGroup {
	title: string;
	items: RelatedIndicator[];
}

/** Pseudo-kind for ATT&CK technique ids, which results carry as `ttps`. */
export const TTP_KIND = 'ttp';

const GROUPS: { title: string; test: (kind: string) => boolean }[] = [
	{ title: 'Network', test: (k) => k.startsWith('network.') },
	{ title: 'Host', test: (k) => k.startsWith('host.') },
	{ title: 'Files', test: (k) => k.startsWith('file.') || k.startsWith('hash.') },
	{
		title: 'Detections',
		test: (k) => k.startsWith('detection.') || k.startsWith('attribution.') || k === TTP_KIND
	}
];

/**
 * Indicators (and ATT&CK techniques) that share samples with `self`, grouped by
 * topic and ordered by how many samples they share. Built from result hits that
 * matched `self`, so counts cover only the results read.
 */
export function relatedIndicators(
	hits: ResultHit[],
	self: { kind: string; value: string },
	perGroup = 8
): RelationGroup[] {
	const selfKey = `${self.kind}|${self.value.toLowerCase()}`;
	const seen = new Map<string, { kind: string; value: string; shas: Set<string>; first: string }>();
	const note = (kind: string, value: string, hit: ResultHit) => {
		const key = `${kind}|${value.toLowerCase()}`;
		if (key === selfKey) return;
		const e = seen.get(key);
		if (e) {
			e.shas.add(hit.sha256);
			if (hit.created < e.first) e.first = hit.created;
		} else {
			seen.set(key, { kind, value, shas: new Set([hit.sha256]), first: hit.created });
		}
	};
	for (const hit of hits) {
		for (const ind of hit.indicators) note(ind.kind, ind.value, hit);
		for (const t of hit.ttps) note(TTP_KIND, t, hit);
	}
	const all = [...seen.values()].map((e) => ({
		kind: e.kind,
		value: e.value,
		samples: e.shas.size,
		first: e.first
	}));
	const out: RelationGroup[] = [];
	const other: RelatedIndicator[] = [];
	const buckets = GROUPS.map((g) => ({ title: g.title, items: [] as RelatedIndicator[] }));
	for (const item of all) {
		const i = GROUPS.findIndex((g) => g.test(item.kind));
		(i >= 0 ? buckets[i].items : other).push(item);
	}
	for (const b of [...buckets, { title: 'Other', items: other }]) {
		if (b.items.length === 0) continue;
		b.items.sort((a, z) => z.samples - a.samples || a.value.localeCompare(z.value));
		out.push({ title: b.title, items: b.items.slice(0, perGroup) });
	}
	return out;
}
