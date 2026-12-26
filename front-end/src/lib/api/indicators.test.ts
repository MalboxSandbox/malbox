import { describe, expect, it } from 'vitest';
import { listIndicators, lookupIndicator } from './indicators';
import type { IndicatorPage, LookupResponse } from './types';

interface Call {
	path: string;
	init?: RequestInit;
}

/** A fetch answering every request with `status` and `body`, recording the calls. */
function fakeFetch(status: number, body: unknown) {
	const calls: Call[] = [];
	const fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
		calls.push({ path: String(input), init });
		return new Response(JSON.stringify(body), {
			status,
			headers: { 'content-type': 'application/json' }
		});
	};
	return { fetch: fetch as typeof globalThis.fetch, calls };
}

describe('listIndicators', () => {
	it('sends the filters as query parameters', async () => {
		const page: IndicatorPage = { items: [], next_cursor: null };
		const { fetch, calls } = fakeFetch(200, page);
		await listIndicators(fetch, { kind: 'network.domain', value: 'a.example', limit: 1 });
		expect(calls.map((c) => c.path)).toEqual([
			'/v1/indicators?kind=network.domain&value=a.example&limit=1'
		]);
	});
});

describe('lookupIndicator', () => {
	it('posts the request as JSON and returns the queued connectors', async () => {
		const queued: LookupResponse = { indicator_id: 7, queued: ['urlhaus'] };
		const { fetch, calls } = fakeFetch(202, queued);
		const req = { kind: 'network.domain', value: 'a.example' };
		expect(await lookupIndicator(fetch, req)).toEqual(queued);
		expect(calls).toHaveLength(1);
		expect(calls[0].path).toBe('/v1/indicators/lookup');
		expect(calls[0].init?.method).toBe('POST');
		expect(calls[0].init?.headers).toMatchObject({ 'content-type': 'application/json' });
		expect(JSON.parse(String(calls[0].init?.body))).toEqual(req);
	});
});
