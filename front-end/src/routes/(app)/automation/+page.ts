import { listApiKeys } from '#lib/api/auth.ts';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ fetch, depends }) => {
	depends('malbox:api-keys');
	const keys = await listApiKeys(fetch);
	return { keys };
};
