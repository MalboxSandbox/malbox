import { getSearchCapabilities, search, searchFacets } from '#lib/api/search.ts';
import { isApiError } from '#lib/api/errors.ts';
import { buildQuery, parseFilters } from '#lib/search/query.ts';
import { sampleNames } from '#lib/search/names.ts';
import { FACETS, INDICES, type TabTotal } from '#lib/search/tabs.ts';
import type { FacetResponse, SearchIndex, SearchPage } from '#lib/api/types.ts';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ fetch, depends, url }) => {
	depends('malbox:search');

	const rawIndex = url.searchParams.get('index');
	const index: SearchIndex = INDICES.find((i) => i === rawIndex) ?? 'samples';
	const text = url.searchParams.get('q') ?? '';
	const filters = parseFilters(url.searchParams);

	const capabilities = await getSearchCapabilities(fetch);

	const empty = {
		index,
		text,
		filters,
		capabilities,
		queries: {} as Record<SearchIndex, string>,
		page: null as SearchPage<unknown> | null,
		facets: null as FacetResponse | null,
		totals: {} as Partial<Record<SearchIndex, TabTotal | null>>,
		names: new Map<string, string>(),
		error: null as string | null
	};
	if (!text.trim() && filters.length === 0) return { ...empty, landing: true };

	// One query per tab: filters on fields a tab lacks are left out of it.
	const queries = Object.fromEntries(
		INDICES.map((i) => [
			i,
			buildQuery(text, filters, new Set(capabilities.indices[i].map((f) => f.name)))
		])
	) as Record<SearchIndex, string>;

	const others = Promise.all(
		INDICES.filter((i) => i !== index).map(async (i) => {
			if (!queries[i]) return [i, null] as const;
			try {
				const p = await search<unknown>(fetch, i, { q: queries[i], limit: 1 });
				return [i, p.total] as const;
			} catch {
				return [i, null] as const;
			}
		})
	);

	if (!queries[index]) {
		return { ...empty, queries, totals: Object.fromEntries(await others), landing: false };
	}

	try {
		const [page, facets] = await Promise.all([
			search<unknown>(fetch, index, { q: queries[index], limit: 25 }),
			searchFacets(fetch, index, { q: queries[index], fields: FACETS[index], size: 8 })
		]);
		const shas = (page.items as { sha256?: string | null }[]).flatMap((h) =>
			index !== 'tasks' && h.sha256 ? [h.sha256] : []
		);
		const [rest, names] = await Promise.all([others, sampleNames(fetch, shas)]);
		return {
			...empty,
			queries,
			page,
			facets,
			names,
			totals: { ...Object.fromEntries(rest), [index]: page.total },
			landing: false
		};
	} catch (e) {
		if (isApiError(e) && e.status === 422) {
			return {
				...empty,
				queries,
				totals: Object.fromEntries(await others),
				error: e.fieldErrors?.q?.[0] ?? e.message,
				landing: false
			};
		}
		throw e;
	}
};
