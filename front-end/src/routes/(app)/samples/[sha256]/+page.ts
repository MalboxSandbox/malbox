import { error } from '@sveltejs/kit';
import { getSampleReport } from '#lib/api/samples.ts';
import { getTaskReport } from '#lib/api/tasks.ts';
import { isApiError } from '#lib/api/errors.ts';
import { resolveRunId } from '#lib/report/runs.ts';
import type { PageLoad } from './$types';

// Only the shown report is loaded, with every plugin's report outline (its
// sections with the blocks the Overview reads): one request besides the
// layout's overview. A group of sections loads in full when it is opened;
// other runs load when their tab is opened (`?run=`).
export const load: PageLoad = async ({ fetch, params, parent, depends, url }) => {
	depends('malbox:sample-report');
	const sha256 = params.sha256;
	const { overview } = await parent();
	const activeRunId = resolveRunId(overview.tasks, url.searchParams.get('run'));

	const activeRun =
		activeRunId === 'combined'
			? null
			: await getTaskReport(fetch, Number(activeRunId), { include: 'outline' }).catch(() => null);

	// Without a run report (combined view, or it failed to load) the sample's
	// latest report of each plugin is shown.
	const report =
		activeRun ??
		(await getSampleReport(fetch, sha256, { include: 'outline' }).catch((err) => {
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
