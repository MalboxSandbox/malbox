import { redirect } from '@sveltejs/kit';
import { auth } from '#lib/stores/auth.svelte.ts';
import type { LayoutLoad } from './$types';

export const load: LayoutLoad = async ({ fetch, url }) => {
	const me = await auth.load(fetch);
	if (!me) {
		throw redirect(303, '/auth/login?next=' + encodeURIComponent(url.pathname + url.search));
	}
	if (me.password_change_required) {
		throw redirect(303, '/auth/change-password');
	}
	return { me };
};
