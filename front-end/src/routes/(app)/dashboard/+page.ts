import { getTaskCounts } from '#lib/api/tasks.ts';
import { listMachines } from '#lib/api/machines.ts';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ fetch, depends }) => {
	depends('malbox:tasks');
	depends('malbox:machines');
	const [counts, machines] = await Promise.all([getTaskCounts(fetch), listMachines(fetch)]);
	return { counts, machines };
};
