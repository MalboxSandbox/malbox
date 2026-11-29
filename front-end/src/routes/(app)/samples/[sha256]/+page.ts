import { error } from '@sveltejs/kit';
import { getSampleReport } from '#lib/api/samples.ts';
import { getTaskReport } from '#lib/api/tasks.ts';
import { isApiError } from '#lib/api/errors.ts';
import type { TaskSummary } from '#lib/api/types.ts';
import type { PageLoad } from './$types';

/**
 * The run shown on the page: `?run=` when it names one of the sample's tasks
 * (or `combined`), else the latest completed task, else the latest task.
 */
function resolveRunId(tasks: TaskSummary[], requested: string | null): string {
	if (requested === 'combined') return requested;
	if (requested && tasks.some((t) => String(t.id) === requested)) return requested;
	const sorted = [...tasks].sort(
		(a, b) => new Date(b.created_on).getTime() - new Date(a.created_on).getTime()
	);
	const latest = sorted.find((t) => t.status === 'completed') ?? sorted[0];
	return latest ? String(latest.id) : 'combined';
}

// Only the shown report is loaded, every plugin's full report (with sections)
// embedded: one request besides the layout's overview. Other runs load when
// their tab is opened (`?run=`).
export const load: PageLoad = async ({ fetch, params, parent, depends, url }) => {
	depends('malbox:sample-report');
	const sha256 = params.sha256;
	const { overview } = await parent();
	const activeRunId = resolveRunId(overview.tasks, url.searchParams.get('run'));

	const activeRun =
		activeRunId === 'combined'
			? null
			: await getTaskReport(fetch, Number(activeRunId), { sections: true }).catch(() => null);

	// Without a run report (combined view, or it failed to load) the sample's
	// latest report of each plugin is shown.
	const report =
		activeRun ??
		(await getSampleReport(fetch, sha256, { sections: true }).catch((err) => {
			if (isApiError(err) && err.status === 404) {
				throw error(404, 'Sample report not found');
			}
			throw err;
		}));

	return {
		activeRunId,
		activeRun,
		report,
		plugins: report.plugins,
		tasks: overview.tasks,
		sample: overview.sample,
		aggregate: overview.aggregate,
		appearances: overview.appearances
	};
};
