import { error } from '@sveltejs/kit';
import {
	getSearchCapabilities,
	search,
	searchFacets,
	searchHistogram,
	type SearchHistogram
} from '#lib/api/search.ts';
import { clause, indicatorQuery, isPivotKind } from '#lib/search/query.ts';
import { sampleNames } from '#lib/search/names.ts';
import { relatedIndicators, TTP_KIND } from '#lib/search/relations.ts';
import { getIndicator, listIndicators } from '#lib/api/indicators.ts';
import type {
	FacetResponse,
	IndicatorDetail,
	IndicatorPage,
	ResultHit,
	SampleHit,
	SearchPage
} from '#lib/api/types.ts';
import type { PageLoad } from './$types';

/** Findings read to build the relations; counts cover only these. */
export const _RELATION_RESULTS = 100;

/** The stored indicator (with its connectors' answers), or `null` when none is visible. */
async function loadEntity(
	fetchFn: typeof fetch,
	kind: string,
	value: string
): Promise<IndicatorDetail | null> {
	if (kind === TTP_KIND) return null;
	const page = await listIndicators(fetchFn, { kind, value, limit: 1 }).catch(
		(): IndicatorPage => ({ items: [], next_cursor: null })
	);
	const found = page.items[0];
	if (!found) return null;
	return getIndicator(fetchFn, found.id).catch(() => null);
}

export const load: PageLoad = async ({ fetch, params, depends }) => {
	depends('malbox:indicator');
	const kind = params.kind;
	const value = params.value;
	if (!isPivotKind(kind) || !value) error(404, 'Unknown indicator');

	const qResults = indicatorQuery(kind, value, 'results');
	const [capabilities, results, entity] = await Promise.all([
		getSearchCapabilities(fetch),
		search<ResultHit>(fetch, 'results', { q: qResults, limit: _RELATION_RESULTS }),
		loadEntity(fetch, kind, value)
	]);

	// Viewers who do not see every task cannot search report content on
	// samples (it is absent from their capabilities): find the samples through
	// the most recent findings they can see instead, as many as fit in a query.
	const sampleFields = new Set(capabilities.indices.samples.map((f) => f.name));
	const direct = indicatorQuery(kind, value, 'samples', sampleFields);
	const qSamples = sampleFields.has(kind)
		? direct
		: [direct, ...[...new Set(results.items.map((r) => clause('sha256', r.sha256)))].slice(0, 50)]
				.filter(Boolean)
				.join(' OR ');
	const none: SearchPage<SampleHit> = {
		items: [],
		next_cursor: null,
		has_more: false,
		total: { value: 0, relation: 'eq' }
	};

	const [samples, facets, histogram] = await Promise.all([
		qSamples ? search<SampleHit>(fetch, 'samples', { q: qSamples, limit: 25 }) : none,
		qSamples
			? searchFacets(fetch, 'samples', { q: qSamples, fields: ['verdict'], size: 5 }).catch(
					(): FacetResponse | null => null
				)
			: null,
		qSamples
			? searchHistogram(fetch, 'samples', { q: qSamples, interval: 'day' }).catch(
					(): SearchHistogram | null => null
				)
			: null
	]);

	const names = await sampleNames(fetch, [
		...samples.items.map((s) => s.sha256),
		...results.items.map((r) => r.sha256)
	]);

	return {
		kind,
		value,
		qSamples,
		samples,
		facets,
		histogram,
		results,
		names,
		entity,
		relations: relatedIndicators(results.items, { kind, value })
	};
};
