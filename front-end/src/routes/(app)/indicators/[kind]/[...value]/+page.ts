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
import {
	RELATIONS_PER_GROUP,
	relatedIndicators,
	TTP_KIND,
	type RelationUnit
} from '#lib/search/relations.ts';
import { getIndicator, listIndicators } from '#lib/api/indicators.ts';
import type {
	FacetResponse,
	IndicatorDetail,
	IndicatorPage,
	ResultHit,
	SampleHit,
	SearchFieldInfo,
	SearchIndex,
	SearchPage
} from '#lib/api/types.ts';
import type { PageLoad } from './$types';

/** Findings read for the findings list and the relations facets cannot count. */
export const _RELATION_RESULTS = 100;

/** Most fields one facet request takes. */
const FACET_FIELDS_PER_REQUEST = 5;

/** Facetable indicator fields of an index. */
const facetKinds = (fields: SearchFieldInfo[]) =>
	fields.filter((f) => f.indicator && f.facetable).map((f) => f.name);

/**
 * Top values of every field in `fields` over the documents matching `q`, a few
 * fields per request. Fields whose request fails are left out.
 */
async function facetAll(
	fetchFn: typeof fetch,
	index: SearchIndex,
	q: string,
	fields: string[]
): Promise<FacetResponse> {
	const requests: Promise<FacetResponse | null>[] = [];
	for (let i = 0; q && i < fields.length; i += FACET_FIELDS_PER_REQUEST) {
		requests.push(
			searchFacets(fetchFn, index, {
				q,
				fields: fields.slice(i, i + FACET_FIELDS_PER_REQUEST),
				// The indicator itself takes one value of its own kind.
				size: RELATIONS_PER_GROUP + 1
			}).catch(() => null)
		);
	}
	const pages = (await Promise.all(requests)).filter((p) => p !== null);
	return {
		facets: Object.assign({}, ...pages.map((p) => p.facets)),
		window_days: pages[0]?.window_days ?? null
	};
}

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

	// Relations count samples when the samples index facets indicators for
	// this viewer, findings otherwise.
	const sampleKinds = facetKinds(capabilities.indices.samples);
	const relationUnit: RelationUnit = sampleKinds.length > 0 ? 'sample' : 'finding';

	const [samples, facets, histogram, relationFacets] = await Promise.all([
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
			: null,
		relationUnit === 'sample'
			? facetAll(fetch, 'samples', qSamples, sampleKinds)
			: facetAll(fetch, 'results', qResults, facetKinds(capabilities.indices.results))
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
		relationUnit,
		relationWindowDays: relationFacets.window_days,
		relations: relatedIndicators(
			relationFacets.facets,
			results.items,
			{ kind, value },
			relationUnit
		)
	};
};
