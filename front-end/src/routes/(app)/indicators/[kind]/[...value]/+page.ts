import { error } from '@sveltejs/kit';
import { search, searchFacets, searchHistogram, type SearchHistogram } from '#lib/api/search.ts';
import { indicatorQuery, isPivotKind } from '#lib/search/query.ts';
import { sampleNames } from '#lib/search/names.ts';
import { relatedIndicators } from '#lib/search/relations.ts';
import type { FacetResponse, ResultHit, SampleHit } from '#lib/api/types.ts';
import type { PageLoad } from './$types';

/** Findings read to build the relations; counts cover only these. */
export const _RELATION_RESULTS = 100;

export const load: PageLoad = async ({ fetch, params }) => {
	const kind = params.kind;
	const value = params.value;
	if (!isPivotKind(kind) || !value) error(404, 'Unknown indicator');

	const qSamples = indicatorQuery(kind, value, 'samples');
	const qResults = indicatorQuery(kind, value, 'results');

	const [samples, facets, histogram, results] = await Promise.all([
		search<SampleHit>(fetch, 'samples', { q: qSamples, limit: 25 }),
		searchFacets(fetch, 'samples', { q: qSamples, fields: ['verdict'], size: 5 }).catch(
			(): FacetResponse | null => null
		),
		searchHistogram(fetch, 'samples', { q: qSamples, interval: 'day' }).catch(
			(): SearchHistogram | null => null
		),
		search<ResultHit>(fetch, 'results', { q: qResults, limit: _RELATION_RESULTS })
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
		relations: relatedIndicators(results.items, { kind, value })
	};
};
