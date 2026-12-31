import { formatBytes } from '#lib/api/format.ts';
import type { OperationOutcome } from '#lib/api/operations.ts';
import type { PluginOperation, PluginOperationEvent } from '#lib/api/types.ts';

/** Build output lines kept. */
export const MAX_LOG_LINES = 200;

export interface OperationStep {
	name: string;
	state: 'running' | 'done' | 'failed';
	detail: string;
}

/** How far the running step is. */
export interface OperationProgress {
	done: number;
	/** `null` when unknown. */
	total: number | null;
	label: string;
	bytes: boolean;
}

/** What the events of a plugin operation add up to. */
export interface OperationView {
	steps: OperationStep[];
	progress: OperationProgress | null;
	log: string[];
	outcome: OperationOutcome | null;
}

export function emptyView(): OperationView {
	return { steps: [], progress: null, log: [], outcome: null };
}

/** Adds one event to `view`, in place. Nothing changes after `finished`. */
export function applyEvent(view: OperationView, e: PluginOperationEvent): void {
	if (view.outcome) return;
	switch (e.type) {
		case 'step_started':
			view.progress = null;
			view.steps.push({ name: e.step, state: 'running', detail: '' });
			break;
		case 'step_completed':
		case 'step_failed': {
			const state = e.type === 'step_completed' ? 'done' : 'failed';
			const detail = e.type === 'step_completed' ? e.detail : e.error;
			const running = view.steps.findLast((s) => s.name === e.step && s.state === 'running');
			if (running) Object.assign(running, { state, detail });
			else view.steps.push({ name: e.step, state, detail });
			view.progress = null;
			break;
		}
		case 'build_progress':
			view.progress = { done: e.done, total: e.total || null, label: e.label, bytes: false };
			break;
		case 'download_progress':
			view.progress = { done: e.done, total: e.total, label: e.label, bytes: true };
			break;
		case 'build_output':
			view.log.push(e.line);
			if (view.log.length > MAX_LOG_LINES) view.log.splice(0, view.log.length - MAX_LOG_LINES);
			break;
		case 'finished':
			view.progress = null;
			view.outcome = { status: e.status, version: e.version, error: e.error };
			break;
	}
}

/** Percent done of the running step, or `null` when it cannot be known. */
export function percentOf(progress: OperationProgress | null): number | null {
	if (!progress?.total) return null;
	return Math.min(100, (progress.done / progress.total) * 100);
}

/** `4 MB of 10 MB`, `212 of 340`, or the build's own words when there is no total. */
export function progressText(progress: OperationProgress | null): string {
	if (!progress) return '';
	const amount = (n: number) => (progress.bytes ? formatBytes(n) : String(n));
	if (progress.total === null) return progress.bytes ? amount(progress.done) : progress.label;
	if (!progress.bytes && progress.total === 100) return `${progress.done}%`;
	return `${amount(progress.done)} of ${amount(progress.total)}`;
}

const DOING: Record<PluginOperation['kind'], string> = {
	install: 'Installing',
	update: 'Updating',
	remove: 'Removing'
};

/** One line on what an operation is doing now. */
export function statusLine(kind: PluginOperation['kind'], view: OperationView): string {
	const step = view.steps.at(-1);
	if (!step) return DOING[kind];
	const progress = progressText(view.progress);
	return progress ? `${step.name}, ${progress}` : step.name;
}

const FAILED: Record<PluginOperation['kind'], string> = {
	install: 'Install failed.',
	update: 'Update failed.',
	remove: 'Removal failed.'
};

/** One line on why an operation failed. */
export function failureLine(kind: PluginOperation['kind'], view: OperationView): string {
	return (
		view.outcome?.error || view.steps.findLast((s) => s.state === 'failed')?.detail || FAILED[kind]
	);
}
