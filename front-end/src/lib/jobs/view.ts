import type {
	AnalysisStage,
	JobErrorClass,
	JobKind,
	JobState,
	TaskJob,
	TaskTree
} from '#lib/api/types.ts';

/** One analysis job of a run, flattened for the Jobs list. */
export interface JobView {
	id: number;
	analyzer: string;
	kind: JobKind;
	stage: AnalysisStage;
	state: JobState;
	/** Name of the file the job analysed. */
	target: string;
	targetId: number;
	attempts: number;
	maxAttempts: number;
	errorClass: JobErrorClass | null;
	error: string | null;
	/** Wall time from start to finish; null until both are known. */
	durationMs: number | null;
	machineId: number | null;
	/** Stored logs of the job. */
	logCount: number;
}

export interface JobSummary {
	total: number;
	failed: number;
	/** Running now. */
	running: number;
	/** Queued or blocked on another job. */
	waiting: number;
	/** Finished without failing: completed, cached, skipped or canceled. */
	finished: number;
}

export const JOB_STATE_LABEL: Record<JobState, string> = {
	failed: 'Failed',
	running: 'Running',
	ready: 'Queued',
	blocked: 'Waiting',
	completed: 'Completed',
	cached: 'Cached',
	skipped: 'Skipped',
	canceled: 'Canceled'
};

export const JOB_ERROR_LABEL: Record<JobErrorClass, string> = {
	recoverable: 'Error',
	nonrecoverable: 'Error',
	timeout: 'Timed out',
	machine_lost: 'Machine lost'
};

// Failures first, then work still in flight, then finished jobs.
const STATE_ORDER: JobState[] = [
	'failed',
	'running',
	'ready',
	'blocked',
	'completed',
	'cached',
	'skipped',
	'canceled'
];
const STAGE_ORDER: AnalysisStage[] = [
	'filter',
	'extract',
	'static',
	'dynamic',
	'post',
	'review',
	'final'
];

function duration(j: TaskJob): number | null {
	if (!j.started_on || !j.completed_on) return null;
	const ms = new Date(j.completed_on).getTime() - new Date(j.started_on).getTime();
	return Number.isFinite(ms) && ms >= 0 ? ms : null;
}

/** The run's jobs, failed first, then running, waiting and finished; by stage, then id. */
export function taskJobViews(tree: TaskTree): JobView[] {
	const names = new Map(tree.artifacts.map((a) => [a.id, a.name]));
	return [...tree.jobs]
		.sort(
			(a, b) =>
				STATE_ORDER.indexOf(a.state) - STATE_ORDER.indexOf(b.state) ||
				STAGE_ORDER.indexOf(a.stage) - STAGE_ORDER.indexOf(b.stage) ||
				a.id - b.id
		)
		.map((j) => ({
			id: j.id,
			analyzer: j.analyzer,
			kind: j.kind,
			stage: j.stage,
			state: j.state,
			target: names.get(j.artifact_id) ?? `artifact #${j.artifact_id}`,
			targetId: j.artifact_id,
			attempts: j.attempts,
			maxAttempts: j.max_attempts,
			errorClass: j.error_class,
			error: j.error_message,
			durationMs: duration(j),
			machineId: j.machine_id,
			logCount: j.log_count
		}));
}

export function jobSummary(jobs: Pick<JobView, 'state'>[]): JobSummary {
	const s: JobSummary = { total: jobs.length, failed: 0, running: 0, waiting: 0, finished: 0 };
	for (const j of jobs) {
		if (j.state === 'failed') s.failed++;
		else if (j.state === 'running') s.running++;
		else if (j.state === 'ready' || j.state === 'blocked') s.waiting++;
		else s.finished++;
	}
	return s;
}

/**
 * What a job worked on, for a list of the run's jobs: the plugin whose
 * recording it read, or the file it analysed. Null for the sample itself,
 * which goes without saying.
 */
export function jobSubject(
	job: Pick<JobView, 'target' | 'targetId'>,
	tree: TaskTree,
	pluginName: (name: string) => string
): string | null {
	if (job.targetId === tree.root_artifact_id) return null;
	const recording = tree.edges.find(
		(e) =>
			e.child_artifact_id === job.targetId &&
			(e.relation === 'output' || e.relation === 'pcap' || e.relation === 'telemetry') &&
			e.source_plugin
	);
	return recording?.source_plugin ? pluginName(recording.source_plugin) : job.target;
}
