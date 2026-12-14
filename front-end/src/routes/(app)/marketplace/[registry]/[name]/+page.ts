import { error } from '@sveltejs/kit';
import { getMarketplacePlugin } from '#lib/api/marketplace.ts';
import { isApiError } from '#lib/api/errors.ts';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ fetch, params, depends }) => {
	depends('malbox:marketplace');
	try {
		return { detail: await getMarketplacePlugin(fetch, params.registry, params.name) };
	} catch (err) {
		if (isApiError(err) && err.status === 404) {
			throw error(404, `Plugin ${params.name} not found in registry ${params.registry}`);
		}
		throw err;
	}
};
