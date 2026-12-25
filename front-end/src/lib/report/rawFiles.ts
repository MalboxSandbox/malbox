import type { ArtifactLink, JobLog, TaskJob, TaskTree } from '#lib/api/types.ts';
import { taskTelemetryViews, toPreviewLink } from '#lib/artifacts/view.ts';
import { jobSubject } from '#lib/jobs/view.ts';

/** A raw file a run left behind: a telemetry recording or a job's log. */
export interface RawFile {
	/** Unique within the run. */
	key: string;
	kind: 'telemetry' | 'log';
	/** Name as the plugin gave it, such as `cape/logs` or `guest-boot1.log`. */
	name: string;
	/** Who made it and, where that alone is unclear, from what: `Behaviour · CAPE Monitor`. */
	source: string;
	/** For the icon: `JSON` or `LOG` for a log, else the file's own tag. */
	tag: string;
	/** Stored content, with its size and download address. */
	link: ArtifactLink;
	/** True when a size limit cut the file short. */
	truncated: boolean;
}

type PluginName = (name: string) => string;

/** Joins a file's plugin with what it worked on, unless that says the same. */
function sourceLabel(plugin: string, detail: string | null): string {
	return detail && detail !== plugin ? `${plugin} · ${detail}` : plugin;
}

/**
 * The run's telemetry with stored content, by artifact id. Empty without
 * `artifact:download`, which withholds the content.
 */
export function telemetryFiles(tree: TaskTree, pluginName: PluginName): RawFile[] {
	return taskTelemetryViews(tree).flatMap((v) => {
		const link = toPreviewLink(v);
		if (!link) return [];
		const plugin = v.producedBy ? pluginName(v.producedBy) : 'Unknown plugin';
		// A plugin that reads another one's recording runs once per recording.
		const detail =
			v.parentId === null
				? null
				: jobSubject({ targetId: v.parentId, target: v.parentName ?? '' }, tree, pluginName);
		return [
			{
				key: `artifact-${v.id}`,
				kind: 'telemetry' as const,
				name: v.path,
				source: sourceLabel(plugin, detail),
				tag: v.tag,
				link,
				truncated: false
			}
		];
	});
}

/** The jobs of a run that have stored logs, oldest first. */
export function jobsWithLogs(tree: TaskTree): TaskJob[] {
	return tree.jobs.filter((j) => j.log_count > 0).sort((a, b) => a.id - b.id);
}

/**
 * The logs of a run's jobs, each plugin's together. The attempt of a job that
 * logged last comes first; logs of its earlier attempts follow, named as such.
 */
export function logFiles(tree: TaskTree, logs: JobLog[], pluginName: PluginName): RawFile[] {
	const targets = new Map(tree.artifacts.map((a) => [a.id, a.name]));
	return jobsWithLogs(tree).flatMap((job) => {
		const own = logs.filter((l) => l.job_id === job.id).sort((a, b) => a.id - b.id);
		const current = own.at(-1)?.attempt;
		const plugins = [...new Set(own.map((l) => l.plugin))];
		const subject = jobSubject(
			{ targetId: job.artifact_id, target: targets.get(job.artifact_id) ?? '' },
			tree,
			pluginName
		);
		return own
			.sort(
				(a, b) =>
					Number(b.attempt === current) - Number(a.attempt === current) ||
					b.attempt - a.attempt ||
					plugins.indexOf(a.plugin) - plugins.indexOf(b.plugin) ||
					a.id - b.id
			)
			.map((l) => ({
				key: `log-${l.id}`,
				kind: 'log' as const,
				name: l.name,
				source:
					sourceLabel(pluginName(l.plugin), subject) +
					(l.attempt === current ? '' : ` · attempt ${l.attempt}`),
				tag: l.format === 'json' ? 'JSON' : 'LOG',
				link: {
					result_name: l.name,
					format: l.format,
					size_bytes: l.size_bytes,
					url: l.content_url,
					artifact_id: l.id,
					analyze: false
				},
				truncated: l.truncated
			}));
	});
}

/** Rows shown before a long list folds; one row over does not fold. */
const FOLD = 8;

/** The files to list: all, or the first few of a long list that is still folded. */
export function foldFiles(files: RawFile[], unfolded: boolean): RawFile[] {
	return unfolded || files.length <= FOLD + 1 ? files : files.slice(0, FOLD);
}
