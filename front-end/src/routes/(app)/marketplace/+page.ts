import { listMarketplacePlugins, listRegistries } from '#lib/api/marketplace.ts';
import { listPlugins } from '#lib/api/plugins.ts';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ fetch, depends }) => {
	depends('malbox:marketplace', 'malbox:plugins');
	const [plugins, registries, loaded] = await Promise.all([
		listMarketplacePlugins(fetch),
		listRegistries(fetch),
		listPlugins(fetch)
	]);
	return { plugins, registries, loaded };
};
