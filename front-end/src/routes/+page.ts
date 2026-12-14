import { auth } from '#lib/stores/auth.svelte.ts';
import { redirect } from '@sveltejs/kit';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ fetch }) => {
	const me = await auth.load(fetch);
	throw redirect(302, me ? '/dashboard' : '/auth/login');
};
