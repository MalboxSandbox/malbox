import type {
	CancelCause,
	DetonationEnd,
	DropReason,
	ErrorCode,
	GapCode,
	JobOutcome,
	JobState,
	SkipReason,
	StopReason,
	TaskGap
} from '#lib/api/types.ts';

/**
 * Outcome codes in words, one table per vocabulary. A code from a newer
 * server that a table lacks is shown as sent.
 */

export const ERROR_LABEL: Record<ErrorCode, string> = {
	plugin_error: 'Plugin error',
	configuration: 'Plugin not set up correctly',
	invalid_input: 'File damaged or malformed',
	unsupported_input: 'File type not supported',
	tool_failed: 'Tool failed',
	tool_timeout: 'Tool took too long',
	resource_limit: 'Ran out of memory or disk space',
	unavailable: 'Service did not answer',
	timeout: 'Did not finish in time',
	plugin_crashed: 'Plugin crashed',
	plugin_not_ready: 'Plugin was not ready in time',
	plugin_missing: 'Plugin not installed',
	plugin_incompatible: 'Plugin not compatible with this version of Malbox',
	protocol_violation: 'Plugin broke an output rule',
	invalid_report: 'Plugin report could not be read',
	params_changed: 'Plugin settings changed after submission',
	no_machine: 'No machine can run it',
	machine_unavailable: 'Machine out of service',
	no_profile: 'No detonation profile fits the file',
	snapshot_invalid: 'Machine snapshot not usable',
	machine_lost: 'Machine stopped working',
	launch_failed: 'Sample could not be started',
	interrupted: 'Interrupted by a restart',
	internal: 'Internal error'
};

export const SKIP_LABEL: Record<SkipReason, string> = {
	dropped_by_plugin: 'Stopped by an earlier plugin',
	members_detonated: 'Files inside the archive were run instead',
	detonation_budget: 'Detonation limit reached',
	not_enough_time: 'Not enough time left',
	task_incomplete: 'Run did not complete',
	no_indicators: 'No indicators to look up'
};

export const CANCEL_LABEL: Record<CancelCause, string> = {
	user: 'Canceled by a user',
	task_canceled: 'The run was canceled',
	parent_canceled: 'The file it came from was canceled',
	task_deadline: 'Run deadline reached',
	artifact_deadline: 'Time limit per file reached'
};

export const DROP_LABEL: Record<DropReason, string> = {
	too_large: 'File too large',
	max_depth: 'Nested too deep',
	max_artifacts: 'File limit reached',
	max_total_bytes: 'Storage limit reached',
	discarded: 'Discarded by an artifact rule'
};

export const GAP_LABEL: Record<GapCode, string> = {
	time_limit: 'Time limit reached',
	event_limit: 'Event limit reached',
	events_lost: 'Events lost',
	file_limit: 'File limit reached',
	size_limit: 'Size limit reached',
	tool_failed: 'A bundled tool failed',
	stopped_early: 'Tool stopped early',
	monitor_failed: 'Monitor failed',
	monitor_silent: 'Monitor went quiet',
	plugin_failed: 'Plugin failed',
	capture_failed: 'Network capture incomplete',
	log_limit: 'Log limit reached',
	unknown: 'Data missing'
};

export const STOP_LABEL: Record<StopReason, string> = {
	timeout: 'Time limit reached',
	sample_exited: 'Every process of the sample had exited',
	rule: 'A rule of the detonation package ended it',
	runner_ended: 'The plugin running the sample ended it',
	launch_failed: 'The sample could not be started',
	reboot_failed: 'The machine did not come back from a reboot',
	canceled: 'The job was canceled',
	failed: 'The detonation failed'
};

function label<T extends string>(table: Record<T, string>, code: T): string {
	return Object.hasOwn(table, code) ? table[code] : code;
}

export const errorLabel = (code: ErrorCode) => label(ERROR_LABEL, code);
export const skipLabel = (reason: SkipReason) => label(SKIP_LABEL, reason);
export const cancelLabel = (cause: CancelCause) => label(CANCEL_LABEL, cause);
export const dropLabel = (reason: DropReason) => label(DROP_LABEL, reason);
export const stopLabel = (reason: StopReason) => label(STOP_LABEL, reason);

/** Why something is missing from a task's results, by the vocabulary its `kind` names. */
export function gapLabel(gap: Pick<TaskGap, 'kind' | 'code'>): string {
	const { kind, code } = gap as TaskGap;
	switch (kind) {
		case 'gap':
			return label(GAP_LABEL, code);
		case 'job_failed':
			return errorLabel(code);
		case 'job_skipped':
			return skipLabel(code);
		case 'artifact_dropped':
			return dropLabel(code);
		case 'canceled':
			return cancelLabel(code);
		default:
			return code;
	}
}

/**
 * Why a job failed, was skipped or was canceled, or what a finished one is
 * missing: the reason and the job's own message. Null for a job that has
 * nothing to explain.
 */
export function jobNote(job: { state: JobState } & JobOutcome): string | null {
	const why = (reason: string) => (job.error_message ? `${reason}: ${job.error_message}` : reason);
	switch (job.state) {
		case 'failed':
			return why(job.error_code ? errorLabel(job.error_code) : 'Failed');
		case 'skipped':
			return why(job.skip_reason ? skipLabel(job.skip_reason) : 'Skipped');
		case 'canceled':
			return why(job.canceled_by ? cancelLabel(job.canceled_by) : 'Canceled');
		default: {
			const missing = new Set(job.gaps.map((g) => label(GAP_LABEL, g.code)));
			return missing.size > 0 ? `Incomplete: ${[...missing].join(', ')}` : null;
		}
	}
}

/** How a detonation's observation ended, as a sentence for its results. */
export function detonationNotice(end: DetonationEnd): string {
	if (end.reason === 'launch_failed') {
		return `${stopLabel(end.reason)}, so nothing was observed.`;
	}
	const reason = stopLabel(end.reason);
	const why = `${reason.charAt(0).toLowerCase()}${reason.slice(1)}`;
	if (end.reason === 'sample_exited') return `Ended after ${end.observed_secs} s: ${why}.`;
	const running = end.sample_running
		? ' The sample was still running, so later behaviour was not observed.'
		: '';
	return `Observation ended after ${end.observed_secs} s: ${why}.${running}`;
}
