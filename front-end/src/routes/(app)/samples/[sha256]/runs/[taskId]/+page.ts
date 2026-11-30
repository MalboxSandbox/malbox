import { error, redirect } from '@sveltejs/kit';
import type { PageLoad } from './$types';

// Runs are shown on the sample page; this old Run details URL opens the run's Artifacts tab there.
export const load: PageLoad = ({ params }) => {
	const taskId = Number(params.taskId);
	if (!Number.isFinite(taskId)) throw error(400, 'Invalid task id');
	redirect(307, `/samples/${params.sha256}?run=${taskId}&tab=artifacts`);
};
