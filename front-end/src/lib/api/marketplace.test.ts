import { describe, expect, it } from 'vitest';
import { installPlugin, listMarketplacePlugins } from './marketplace';
import type { PluginOperation } from './types';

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

const operation: PluginOperation = {
	id: '7f1c0a4e-1d1e-4a4b-9a55-0f0f0f0f0f0f',
	kind: 'install',
	plugin: 'yara-scanner',
	status: 'queued',
	error: null,
	version: null,
	requested_by: 'admin',
	started_at: '2026-12-14T10:00:00Z',
	finished_at: null,
	events: []
};

describe('listMarketplacePlugins', () => {
	it('sends the filters as query parameters', async () => {
		const { fetch, calls } = fakeFetch(200, []);
		await listMarketplacePlugins(fetch, { q: 'yara', type: 'guest' });
		expect(calls.map((c) => c.path)).toEqual(['/v1/marketplace/plugins?q=yara&type=guest']);
	});

	it('omits the query string without filters', async () => {
		const { fetch, calls } = fakeFetch(200, []);
		await listMarketplacePlugins(fetch);
		expect(calls[0].path).toBe('/v1/marketplace/plugins');
	});
});

describe('installPlugin', () => {
	it('posts the request as JSON and returns the operation', async () => {
		const { fetch, calls } = fakeFetch(202, operation);
		const req = { plugin: 'yara-scanner', registry: 'official', strategy: 'prebuilt' as const };
		const op = await installPlugin(fetch, req);
		expect(op).toEqual(operation);
		expect(calls).toHaveLength(1);
		expect(calls[0].path).toBe('/v1/marketplace/install');
		expect(calls[0].init?.method).toBe('POST');
		expect(calls[0].init?.headers).toMatchObject({ 'content-type': 'application/json' });
		expect(JSON.parse(String(calls[0].init?.body))).toEqual(req);
	});

	it('rejects a forbidden request', async () => {
		const { fetch } = fakeFetch(403, { error: 'missing permission plugin:manage' });
		await expect(installPlugin(fetch, { plugin: 'yara-scanner' })).rejects.toMatchObject({
			status: 403,
			kind: 'forbidden'
		});
	});
});
