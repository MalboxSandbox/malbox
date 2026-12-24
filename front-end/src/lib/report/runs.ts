import { isTerminalStatus } from '#lib/api/format.ts';
import type { TaskStatus, TaskSummary } from '#lib/api/types.ts';

/** How many runs the run menu lists before folding the older ones. */
export const RUNS_SHOWN = 4;

/** The sample's runs, newest first. */
export function newestFirst<T extends Pick<TaskSummary, 'created_on'>>(tasks: T[]): T[] {
	return [...tasks].sort(
		(a, b) => new Date(b.created_on).getTime() - new Date(a.created_on).getTime()
	);
}

/**
 * The run a page shows: `requested` when it names one of the sample's runs (or
 * `combined`), else the newest one, whatever its status.
 */
export function resolveRunId(tasks: TaskSummary[], requested: string | null): string {
	if (requested === 'combined') return requested;
	if (requested && tasks.some((t) => String(t.id) === requested)) return requested;
	const latest = newestFirst(tasks)[0];
	return latest ? String(latest.id) : 'combined';
}

/** The runs a folded menu lists: the first few, and the open one wherever it is. */
export function shownRuns<T extends Pick<TaskSummary, 'id'>>(runs: T[], activeId: string): T[] {
	return runs.filter((r, i) => i < RUNS_SHOWN || String(r.id) === activeId);
}

/** A run's state when it needs attention; null for one that simply finished. */
export type RunAlert = 'running' | 'failed' | 'canceled' | null;

export function runAlert(status: TaskStatus): RunAlert {
	if (!isTerminalStatus(status)) return 'running';
	return status === 'failed' || status === 'canceled' ? status : null;
}

export const RUN_ALERT_LABEL: Record<Exclude<RunAlert, null>, string> = {
	running: 'Running',
	failed: 'Failed',
	canceled: 'Canceled'
};

/** When a run started, as its name: "Dec 23, 9:16 PM". */
export function runDate(iso: string): string {
	return new Date(iso).toLocaleString(undefined, {
		month: 'short',
		day: 'numeric',
		hour: 'numeric',
		minute: '2-digit'
	});
}

export function timeAgo(iso: string, now = Date.now()): string {
	const seconds = Math.floor((now - new Date(iso).getTime()) / 1000);
	if (seconds < 60) return 'just now';
	const minutes = Math.floor(seconds / 60);
	if (minutes < 60) return `${minutes}m ago`;
	const hours = Math.floor(minutes / 60);
	if (hours < 24) return `${hours}h ago`;
	const days = Math.floor(hours / 24);
	if (days < 7) return `${days}d ago`;
	const weeks = Math.floor(days / 7);
	if (weeks < 5) return `${weeks}w ago`;
	return `${Math.floor(days / 30)}mo ago`;
}
