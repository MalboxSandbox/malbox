import { listSessions } from '#lib/api/auth.ts';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ fetch, depends }) => {
	depends('malbox:sessions');
	const sessions = await listSessions(fetch);
	return { sessions };
};
