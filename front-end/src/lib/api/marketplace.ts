import { requestJson, type FetchLike } from './client';
import type {
	InstallPluginRequest,
	MarketplacePlugin,
	MarketplacePluginDetail,
	MarketplaceRegistry,
	PluginOperation,
	PluginType,
	RefreshRegistriesRequest,
	RegistryRefresh,
	UpdatePluginRequest
} from './types';

function postJson<T>(fetchFn: FetchLike, path: string, body: unknown): Promise<T> {
	return requestJson<T>(fetchFn, path, {
		method: 'POST',
		headers: { 'content-type': 'application/json' },
		body: JSON.stringify(body)
	});
}

export async function listRegistries(fetchFn: FetchLike): Promise<MarketplaceRegistry[]> {
	return requestJson<MarketplaceRegistry[]>(fetchFn, '/v1/marketplace/registries');
}

export async function refreshRegistries(
	fetchFn: FetchLike,
	body: RefreshRegistriesRequest = {}
): Promise<RegistryRefresh[]> {
	return postJson<RegistryRefresh[]>(fetchFn, '/v1/marketplace/registries/refresh', body);
}

export async function listMarketplacePlugins(
	fetchFn: FetchLike,
	params: { q?: string; type?: PluginType; registry?: string } = {}
): Promise<MarketplacePlugin[]> {
	const query = new URLSearchParams();
	if (params.q) query.set('q', params.q);
	if (params.type) query.set('type', params.type);
	if (params.registry) query.set('registry', params.registry);
	const qs = query.toString();
	return requestJson<MarketplacePlugin[]>(
		fetchFn,
		qs ? `/v1/marketplace/plugins?${qs}` : '/v1/marketplace/plugins'
	);
}

export async function getMarketplacePlugin(
	fetchFn: FetchLike,
	registry: string,
	name: string
): Promise<MarketplacePluginDetail> {
	return requestJson<MarketplacePluginDetail>(
		fetchFn,
		`/v1/marketplace/plugins/${encodeURIComponent(registry)}/${encodeURIComponent(name)}`
	);
}

export async function installPlugin(
	fetchFn: FetchLike,
	req: InstallPluginRequest
): Promise<PluginOperation> {
	return postJson<PluginOperation>(fetchFn, '/v1/marketplace/install', req);
}

export async function updatePlugin(
	fetchFn: FetchLike,
	req: UpdatePluginRequest
): Promise<PluginOperation> {
	return postJson<PluginOperation>(fetchFn, '/v1/marketplace/update', req);
}

export async function removePlugin(fetchFn: FetchLike, plugin: string): Promise<PluginOperation> {
	return postJson<PluginOperation>(fetchFn, '/v1/marketplace/remove', { plugin });
}

export async function listOperations(fetchFn: FetchLike): Promise<PluginOperation[]> {
	return requestJson<PluginOperation[]>(fetchFn, '/v1/marketplace/operations');
}

export async function getOperation(fetchFn: FetchLike, id: string): Promise<PluginOperation> {
	return requestJson<PluginOperation>(
		fetchFn,
		`/v1/marketplace/operations/${encodeURIComponent(id)}`
	);
}
