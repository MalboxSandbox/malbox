import { requestJson, type FetchLike } from './client';
import type { FacetResponse, SearchCapabilities, SearchIndex, SearchPage } from './types';

export async function getSearchCapabilities(fetchFn: FetchLike): Promise<SearchCapabilities> {
	return requestJson<SearchCapabilities>(fetchFn, '/v1/search/capabilities');
}

export async function search<T>(
	fetchFn: FetchLike,
	index: SearchIndex,
	p: { q: string; cursor?: string; limit?: number }
): Promise<SearchPage<T>> {
	const params = new URLSearchParams();
	params.set('q', p.q);
	if (p.cursor) params.set('cursor', p.cursor);
	if (p.limit !== undefined) params.set('limit', String(p.limit));
	return requestJson<SearchPage<T>>(fetchFn, `/v1/search/${index}?${params.toString()}`);
}

export async function searchFacets(
	fetchFn: FetchLike,
	index: SearchIndex,
	p: { q: string; fields: string[]; size?: number }
): Promise<FacetResponse> {
	const params = new URLSearchParams();
	params.set('q', p.q);
	params.set('fields', p.fields.join(','));
	if (p.size !== undefined) params.set('size', String(p.size));
	return requestJson<FacetResponse>(fetchFn, `/v1/search/${index}/facets?${params.toString()}`);
}

/** Matches per day/week/month (non-empty buckets, oldest first). */
export interface SearchHistogram {
	interval: 'day' | 'week' | 'month';
	buckets: { start: string; count: number }[];
	/** Buckets only cover this many recent days, when limited. */
	window_days: number | null;
}

export async function searchHistogram(
	fetchFn: FetchLike,
	index: SearchIndex,
	p: { q: string; interval?: 'day' | 'week' | 'month' }
): Promise<SearchHistogram> {
	const params = new URLSearchParams();
	params.set('q', p.q);
	if (p.interval) params.set('interval', p.interval);
	return requestJson<SearchHistogram>(
		fetchFn,
		`/v1/search/${index}/histogram?${params.toString()}`
	);
}
