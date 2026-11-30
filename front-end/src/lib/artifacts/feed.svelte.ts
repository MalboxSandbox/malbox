import { SvelteMap } from 'svelte/reactivity';
import { getTaskTree } from '#lib/api/tasks.ts';
import { refreshOnEvents, subscribeEvents } from '#lib/api/events.ts';
import { isApiError } from '#lib/api/errors.ts';
import type { TaskTree } from '#lib/api/types.ts';

export interface LiveProgress {
	plugin: string;
	progress: number;
	message: string;
}

/**
 * A run's artifact tree (`GET /v1/tasks/{id}/tree`), kept current by live events.
 *
 * Call `load(taskId)` from an effect whenever the task or its status changes,
 * and `watch(taskId)` from an effect while the run or its artifacts are active;
 * `watch` returns the cleanup.
 */
export class TaskTreeFeed {
	tree = $state<TaskTree | null>(null);
	error = $state<string | null>(null);
	/** Latest progress of running jobs, by job id then plugin; fed by progress events. */
	#progress = new SvelteMap<number, SvelteMap<string, LiveProgress>>();
	#taskId: number | null = null;

	/** True while any artifact is still waiting for or under analysis. */
	get active(): boolean {
		return (
			this.tree?.artifacts.some((a) => a.state === 'pending' || a.state === 'running') ?? false
		);
	}

	async load(taskId: number): Promise<void> {
		this.#taskId = taskId;
		try {
			const next = await getTaskTree(fetch, taskId);
			if (taskId !== this.#taskId) return;
			this.tree = next;
			this.error = null;
			this.#progress.clear();
			for (const job of next.jobs) {
				if (job.state !== 'running') continue;
				for (const p of job.progress) this.#setProgress(job.id, p);
			}
		} catch (err) {
			if (taskId === this.#taskId) {
				this.error = isApiError(err) ? err.message : 'Failed to load artifacts';
			}
		}
	}

	/** Refetch on state changes and update progress in place; returns the cleanup. */
	watch(taskId: number): () => void {
		const stopRefresh = refreshOnEvents({ taskId }, () => this.load(taskId));
		const stopProgress = subscribeEvents(
			{ taskId },
			{
				progress: (e) =>
					this.#setProgress(e.job_id, {
						plugin: e.plugin,
						progress: e.progress,
						message: e.message
					})
			}
		);
		return () => {
			stopRefresh();
			stopProgress();
		};
	}

	/** A running job's progress, one entry per plugin sorted by name. */
	jobProgress(jobId: number): LiveProgress[] {
		const plugins = this.#progress.get(jobId);
		if (!plugins) return [];
		return [...plugins.values()].sort((a, b) => a.plugin.localeCompare(b.plugin));
	}

	/** Completion (0–1) of an artifact's least advanced running job, or null if none runs. */
	artifactProgress(artifactId: number): number | null {
		let least: number | null = null;
		for (const job of this.tree?.jobs ?? []) {
			if (job.artifact_id !== artifactId || job.state !== 'running') continue;
			const lives = this.jobProgress(job.id);
			const p = lives.length ? Math.min(...lives.map((l) => l.progress)) : 0;
			least = least === null ? p : Math.min(least, p);
		}
		return least;
	}

	#setProgress(jobId: number, p: LiveProgress) {
		let plugins = this.#progress.get(jobId);
		if (!plugins) {
			plugins = new SvelteMap();
			this.#progress.set(jobId, plugins);
		}
		plugins.set(p.plugin, p);
	}
}
