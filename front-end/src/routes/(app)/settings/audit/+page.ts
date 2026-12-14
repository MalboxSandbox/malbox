import { error } from '@sveltejs/kit';
import { listAudit } from '#lib/api/auth.ts';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ fetch, parent, url }) => {
	const { me } = await parent();
	if (!me.permissions.includes('audit:read')) {
		throw error(403, 'Reading the audit log requires the audit:read permission.');
	}
	const action = url.searchParams.get('action')?.trim() ?? '';
	const actor = url.searchParams.get('actor')?.trim() ?? '';
	const first = await listAudit(fetch, { action, actor });
	return { first, action, actor };
};
