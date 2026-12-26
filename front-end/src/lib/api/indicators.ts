import { request, requestJson, type FetchLike } from './client';
import { buildQueryString } from './tasks';
import type {
	Classification,
	EnrichmentHistoryEntry,
	IndicatorDetail,
	IndicatorPage,
	LookupRequest,
	LookupResponse,
	RefreshRequest,
	SightingPage
} from './types';

export interface ListIndicatorsParams {
	/** Dotted indicator kind; required with `value`. */
	kind?: string;
	/** Exact value, canonicalized for `kind` by the server. */
	value?: string;
	verdict?: Classification;
	/** Only the indicators you looked up. */
	mine?: boolean;
	/** Cursor: `next_cursor` of the previous page. */
	before?: number;
	limit?: number;
}

function postJson<T>(fetchFn: FetchLike, path: string, body: unknown): Promise<T> {
	return requestJson<T>(fetchFn, path, {
		method: 'POST',
		headers: { 'content-type': 'application/json' },
		body: JSON.stringify(body)
	});
}

export async function listIndicators(
	fetchFn: FetchLike,
	q: ListIndicatorsParams = {}
): Promise<IndicatorPage> {
	const qs = buildQueryString({
		kind: q.kind,
		value: q.value,
		verdict: q.verdict,
		mine: q.mine === undefined ? undefined : String(q.mine),
		before: q.before,
		limit: q.limit
	});
	return requestJson<IndicatorPage>(fetchFn, `/v1/indicators${qs}`);
}

export async function getIndicator(fetchFn: FetchLike, id: number): Promise<IndicatorDetail> {
	return requestJson<IndicatorDetail>(fetchFn, `/v1/indicators/${id}`);
}

export async function getIndicatorSightings(
	fetchFn: FetchLike,
	id: number,
	q: { before?: number; limit?: number } = {}
): Promise<SightingPage> {
	const qs = buildQueryString({ before: q.before, limit: q.limit });
	return requestJson<SightingPage>(fetchFn, `/v1/indicators/${id}/sightings${qs}`);
}

export async function getIndicatorHistory(
	fetchFn: FetchLike,
	id: number,
	q: { connector?: string; limit?: number } = {}
): Promise<EnrichmentHistoryEntry[]> {
	const qs = buildQueryString({ connector: q.connector, limit: q.limit });
	return requestJson<EnrichmentHistoryEntry[]>(fetchFn, `/v1/indicators/${id}/history${qs}`);
}

/** Queue a lookup of an indicator with the indicator connectors. */
export async function lookupIndicator(
	fetchFn: FetchLike,
	req: LookupRequest
): Promise<LookupResponse> {
	return postJson<LookupResponse>(fetchFn, '/v1/indicators/lookup', req);
}

/** Ask the indicator connectors again, even when their answers are fresh. */
export async function refreshIndicator(
	fetchFn: FetchLike,
	id: number,
	req: RefreshRequest = {}
): Promise<LookupResponse> {
	return postJson<LookupResponse>(fetchFn, `/v1/indicators/${id}/refresh`, req);
}

/** Drop your lookup of an indicator. */
export async function forgetIndicatorLookup(fetchFn: FetchLike, id: number): Promise<void> {
	await request(fetchFn, `/v1/indicators/${id}/lookup`, { method: 'DELETE' });
}
