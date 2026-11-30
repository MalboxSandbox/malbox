import { error, redirect } from '@sveltejs/kit';
import type { PageLoad } from './$types';

// Plugin reports are shown on the sample page; this old URL opens the plugin's
// results there, in the Static or Dynamic tab it belongs to.
export const load: PageLoad = ({ params }) => {
	const taskId = Number(params.taskId);
	if (!Number.isFinite(taskId)) throw error(400, 'Invalid task id');
	const plugin = encodeURIComponent(params.plugin);
	redirect(307, `/samples/${params.sha256}?run=${taskId}&plugin=${plugin}`);
};
