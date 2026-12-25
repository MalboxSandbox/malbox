import { SvelteMap } from 'svelte/reactivity';
import { listJobLogs } from '#lib/api/tasks.ts';
import type { JobLog, TaskTree } from '#lib/api/types.ts';
import { jobsWithLogs } from './rawFiles.ts';

/**
 * The stored logs of a run's jobs, listed per job.
 *
 * Call `load(tree)` whenever the tree changes. It lists a job again only when
 * its log count changed, and a job that failed only after `retry(tree)`.
 */
export class JobLogsLoader {
	/** What is known of each job, by id, with the log count it was asked for. */
	#jobs = new SvelteMap<number, { count: number; logs: JobLog[]; state: State }>();
	#taskId: number | null = null;
	readonly #fetch: typeof fetch;

	constructor(fetchFn: typeof fetch = (...args) => fetch(...args)) {
		this.#fetch = fetchFn;
	}

	get logs(): JobLog[] {
		return [...this.#jobs.values()].flatMap((j) => j.logs);
	}
	/** True while a job whose logs are not known yet is being listed. */
	get loading(): boolean {
		return [...this.#jobs.values()].some((j) => j.state === 'loading' && j.logs.length === 0);
	}
	get failed(): boolean {
		return [...this.#jobs.values()].some((j) => j.state === 'failed');
	}

	async load(tree: TaskTree): Promise<void> {
		if (tree.task_id !== this.#taskId) {
			this.#jobs.clear();
			this.#taskId = tree.task_id;
		}
		const wanted = jobsWithLogs(tree);
		// A rescan can take a job's logs away.
		for (const id of [...this.#jobs.keys()]) {
			if (!wanted.some((j) => j.id === id)) this.#jobs.delete(id);
		}
		await Promise.all(
			wanted
				.filter((j) => this.#jobs.get(j.id)?.count !== j.log_count)
				.map((j) => this.#list(tree.task_id, j.id, j.log_count))
		);
	}

	async retry(tree: TaskTree): Promise<void> {
		for (const [id, j] of [...this.#jobs]) if (j.state === 'failed') this.#jobs.delete(id);
		await this.load(tree);
	}

	async #list(taskId: number, jobId: number, count: number): Promise<void> {
		const before = this.#jobs.get(jobId)?.logs ?? [];
		const asked = { count, logs: before, state: 'loading' as State };
		this.#jobs.set(jobId, asked);
		let next: typeof asked;
		try {
			const logs = await listJobLogs(this.#fetch, taskId, jobId);
			next = { count, logs, state: 'done' };
		} catch {
			next = { count, logs: before, state: 'failed' };
		}
		// Another run was opened, or the job was asked for again meanwhile.
		if (this.#jobs.get(jobId) === asked) this.#jobs.set(jobId, next);
	}
}

type State = 'loading' | 'done' | 'failed';
