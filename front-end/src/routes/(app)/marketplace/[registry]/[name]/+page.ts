import { redirect } from '@sveltejs/kit';
import { entryKey } from '#lib/marketplace/browse.ts';
import type { PageLoad } from './$types';

// Plugins are shown in the marketplace itself; this old plugin URL opens it there.
export const load: PageLoad = ({ params }) => {
	const key = entryKey(params.registry, params.name);
	redirect(307, `/marketplace?plugin=${encodeURIComponent(key)}`);
};
