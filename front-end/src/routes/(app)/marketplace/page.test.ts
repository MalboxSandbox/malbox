import { describe, expect, it } from 'vitest';
import { load } from './+page';
import { load as loadDetail } from './[registry]/[name]/+page';
import type { MarketplacePlugin, MarketplaceRegistry } from '#lib/api/types.ts';

type Route = (path: string) => { status: number; body: unknown };

function fakeFetch(route: Route) {
	const calls: string[] = [];
	const fetch = async (input: RequestInfo | URL) => {
		const path = String(input);
		calls.push(path);
		const { status, body } = route(path);
		return new Response(JSON.stringify(body), {
			status,
			headers: { 'content-type': 'application/json' }
		});
	};
	return { fetch, calls };
}

const plugin: MarketplacePlugin = {
	registry: 'official',
	name: 'file-info',
	description: 'Extracts basic file metadata',
	plugin_type: 'host',
	official: true,
	authors: ['Malbox Team'],
	license: 'MIT',
	categories: ['analysis'],
	keywords: ['hashes'],
	homepage: null,
	repository: 'MalboxSandbox/malbox-official-plugins',
	latest: null,
	installed: null,
	update_available: false
};

const registry: MarketplaceRegistry = {
	name: 'official',
	kind: 'git',
	location: 'https://github.com/MalboxSandbox/malbox-plugin-registry',
	reference: 'branch main',
	rev: 'a'.repeat(40),
	fetched_at: '2026-12-14T10:00:00Z',
	plugins: 1,
	problems: []
};

describe('marketplace page load', () => {
	it('loads plugins and registries', async () => {
		const { fetch, calls } = fakeFetch((path) =>
			path === '/v1/marketplace/plugins'
				? { status: 200, body: [plugin] }
				: { status: 200, body: [registry] }
		);
		const depends: string[] = [];
		const event = { fetch, depends: (dep: string) => depends.push(dep) };
		const data = await load(event as unknown as Parameters<typeof load>[0]);
		expect(data).toEqual({ plugins: [plugin], registries: [registry] });
		expect([...calls].sort()).toEqual(['/v1/marketplace/plugins', '/v1/marketplace/registries']);
		expect(depends).toEqual(['malbox:marketplace']);
	});
});

describe('marketplace plugin page load', () => {
	const run = (route: Route) => {
		const { fetch, calls } = fakeFetch(route);
		const event = { fetch, params: { registry: 'official', name: 'file-info' }, depends: () => {} };
		return { calls, result: loadDetail(event as unknown as Parameters<typeof loadDetail>[0]) };
	};

	it('loads the plugin of its registry', async () => {
		const detail = { plugin, releases: [], requires: [] };
		const { calls, result } = run(() => ({ status: 200, body: detail }));
		expect(await result).toEqual({ detail });
		expect(calls).toEqual(['/v1/marketplace/plugins/official/file-info']);
	});

	it('maps a missing plugin to a 404', async () => {
		const { result } = run(() => ({ status: 404, body: { error: 'Plugin not found' } }));
		await expect(result).rejects.toMatchObject({ status: 404 });
	});
});
