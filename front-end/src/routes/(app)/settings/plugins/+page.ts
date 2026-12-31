import { redirect } from '@sveltejs/kit';
import type { PageLoad } from './$types';

// Installed plugins are listed in the marketplace.
export const load: PageLoad = () => redirect(307, '/marketplace');
