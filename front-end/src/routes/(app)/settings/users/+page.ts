import { error } from '@sveltejs/kit';
import { listRegistrations, listRoles, listUsers } from '#lib/api/auth.ts';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ fetch, depends, parent }) => {
	const { me } = await parent();
	if (!me.permissions.includes('user:manage')) {
		throw error(403, 'Managing users requires the user:manage permission.');
	}
	depends('malbox:users');
	const [users, roles, registrations] = await Promise.all([
		listUsers(fetch),
		listRoles(fetch),
		listRegistrations(fetch)
	]);
	return { users, roles, registrations };
};
