import { redirect } from '@sveltejs/kit';
import { auth } from '#lib/stores/auth.svelte.ts';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ fetch }) => {
	const me = await auth.load(fetch);
	if (!me) throw redirect(303, '/auth/login');
	return { me };
};
