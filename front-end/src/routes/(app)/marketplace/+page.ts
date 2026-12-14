import { listMarketplacePlugins, listRegistries } from '#lib/api/marketplace.ts';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ fetch, depends }) => {
	depends('malbox:marketplace');
	const [plugins, registries] = await Promise.all([
		listMarketplacePlugins(fetch),
		listRegistries(fetch)
	]);
	return { plugins, registries };
};
