import { getTaskCounts, listTasks } from '#lib/api/tasks.ts';
import { listMachines } from '#lib/api/machines.ts';
import { parseSubmissionFilters, toListTasksParams } from '#lib/submissions/filters.ts';
import type { PageLoad } from './$types';

const PAGE_SIZE = 50;

export const load: PageLoad = async ({ fetch, depends, url }) => {
	depends('malbox:tasks');

	const filters = parseSubmissionFilters(url.searchParams);
	const cursor = url.searchParams.get('cursor') ?? undefined;
	const page = Math.max(1, Number(url.searchParams.get('page')) || 1);
	const params = toListTasksParams(filters);

	const [tasks, total, machines] = await Promise.all([
		listTasks(fetch, { ...params, cursor, limit: PAGE_SIZE }),
		// The total only labels the pager; the list works without it.
		getTaskCounts(fetch, params)
			.then((c) => c.total)
			.catch(() => null),
		// Only feeds the platform filter options; the list works without it.
		listMachines(fetch).catch(() => [])
	]);

	const platforms = [...new Set(machines.map((m) => m.platform))].sort();

	return { tasks, total, page: cursor ? page : 1, pageSize: PAGE_SIZE, filters, platforms };
};
