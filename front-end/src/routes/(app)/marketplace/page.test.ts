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
	it('loads the registries, their plugins and the installed ones', async () => {
		const bodies: Record<string, unknown> = {
			'/v1/marketplace/plugins': [plugin],
			'/v1/marketplace/registries': [registry],
			'/v1/plugins': []
		};
		const { fetch, calls } = fakeFetch((path) => ({ status: 200, body: bodies[path] }));
		const depends: string[] = [];
		const event = { fetch, depends: (...deps: string[]) => depends.push(...deps) };
		const data = await load(event as unknown as Parameters<typeof load>[0]);
		expect(data).toEqual({ plugins: [plugin], registries: [registry], loaded: [] });
		expect([...calls].sort()).toEqual(Object.keys(bodies));
		expect(depends).toEqual(['malbox:marketplace', 'malbox:plugins']);
	});
});

describe('old plugin URL', () => {
	it('opens the plugin in the marketplace', () => {
		const event = { params: { registry: 'official', name: 'file-info' } };
		expect(() => loadDetail(event as unknown as Parameters<typeof loadDetail>[0])).toThrow(
			expect.objectContaining({ status: 307, location: '/marketplace?plugin=official%2Ffile-info' })
		);
	});
});
