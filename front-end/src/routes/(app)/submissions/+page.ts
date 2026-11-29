import { listTasks } from '#lib/api/tasks.ts';
import { listMachines } from '#lib/api/machines.ts';
import { parseSubmissionFilters, toListTasksParams } from '#lib/submissions/filters.ts';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ fetch, depends, url }) => {
	depends('malbox:tasks');

	const filters = parseSubmissionFilters(url.searchParams);

	const [tasks, machines] = await Promise.all([
		listTasks(fetch, { ...toListTasksParams(filters), limit: 50 }),
		// Only feeds the platform filter options; the list works without it.
		listMachines(fetch).catch(() => [])
	]);

	const platforms = [...new Set(machines.map((m) => m.platform))].sort();

	return { tasks, filters, platforms };
};
