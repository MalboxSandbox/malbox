import { error } from '@sveltejs/kit';
import { getSamplePluginReport, getSampleReport } from '#lib/api/samples.ts';
import { getTaskReport, getPluginReport } from '#lib/api/tasks.ts';
import { isApiError } from '#lib/api/errors.ts';
import type { PluginReportView, TaskSummary } from '#lib/api/types.ts';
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

// Only the shown run is loaded: its report plus one full (with sections)
// plugin report per plugin it ran. Other runs load when their tab is opened
// (`?run=`), so request count is bounded by the plugin count, not runs × plugins.
export const load: PageLoad = async ({ fetch, params, parent, depends, url }) => {
	depends('malbox:sample-report');
	const sha256 = params.sha256;
	const { overview } = await parent();
	const activeRunId = resolveRunId(overview.tasks, url.searchParams.get('run'));

	const [sampleReport, activeRun] = await Promise.all([
		getSampleReport(fetch, sha256).catch((err) => {
			if (isApiError(err) && err.status === 404) {
				throw error(404, 'Sample report not found');
			}
			throw err;
		}),
		activeRunId === 'combined' ? null : getTaskReport(fetch, Number(activeRunId)).catch(() => null)
	]);

	// Report envelopes omit sections for payload size; backfill full reports.
	// Without a run report (combined view, or it failed to load) the sample's
	// latest report of each plugin is shown.
	const plugins: PluginReportView[] = await Promise.all(
		(activeRun ?? sampleReport).plugins.map(async (p) => {
			if (p.failed) return p;
			try {
				const full = activeRun
					? await getPluginReport(fetch, activeRun.task.id, p.plugin_name)
					: await getSamplePluginReport(fetch, sha256, p.plugin_name);
				return { ...p, report: full.report, artifacts: full.artifacts };
			} catch {
				return p;
			}
		})
	);

	return {
		sampleReport,
		activeRunId,
		activeRun: activeRun && { ...activeRun, plugins },
		plugins,
		tasks: overview.tasks,
		sample: overview.sample,
		aggregate: overview.aggregate,
		appearances: overview.appearances
	};
};
