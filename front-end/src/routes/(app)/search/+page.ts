import { getSearchCapabilities, search, searchFacets } from '#lib/api/search.ts';
import { isApiError } from '#lib/api/errors.ts';
import type { FacetResponse, SearchIndex, SearchPage } from '#lib/api/types.ts';
import type { PageLoad } from './$types';

const INDICES: readonly SearchIndex[] = ['samples', 'tasks', 'results'];

const FACETS: Record<SearchIndex, string[]> = {
	samples: ['verdict', 'type', 'plugin'],
	tasks: ['status', 'platform', 'verdict'],
	results: ['plugin', 'verdict', 'source', 'type']
};

export const load: PageLoad = async ({ fetch, depends, url }) => {
	depends('malbox:search');

	const rawIndex = url.searchParams.get('index');
	const index: SearchIndex = INDICES.find((i) => i === rawIndex) ?? 'samples';
	const q = url.searchParams.get('q') ?? '';

	const capabilities = await getSearchCapabilities(fetch);

	let page: SearchPage<unknown> | null = null;
	let facets: FacetResponse | null = null;
	let error: string | null = null;

	if (q.trim()) {
		try {
			[page, facets] = await Promise.all([
				search<unknown>(fetch, index, { q, limit: 25 }),
				searchFacets(fetch, index, { q, fields: FACETS[index], size: 10 })
			]);
		} catch (e) {
			if (isApiError(e) && e.status === 422) {
				error = e.fieldErrors?.q?.[0] ?? e.message;
			} else {
				throw e;
			}
		}
	}

	return { index, q, capabilities, page, facets, error };
};
