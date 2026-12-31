import { describe, it, expect } from 'vitest';
import { jobSubject, jobSummary, taskJobViews } from './view';
import type { AnalysisStage, JobState, TaskArtifact, TaskJob, TaskTree } from '#lib/api/types.ts';

function artifact(id: number, name: string): TaskArtifact {
	return {
		id,
		sha256: String(id).padStart(64, '0'),
		size_bytes: 10,
		analyze: true,
		sample_id: id,
		depth: 0,
		artifact_type: 'pe/exe',
		mime: 'application/octet-stream',
		state: 'done',
		drop_reason: null,
		artifact_rule: null,
		priority: 1,
		canceled_by: null,
		promoted_task_id: null,
		name,
		relation: 'root',
		verdict: null,
		content_url: null,
		identification: null
	};
}

function job(
	id: number,
	artifactId: number,
	state: JobState,
	stage: AnalysisStage = 'static',
	extra: Partial<TaskJob> = {}
): TaskJob {
	return {
		id,
		artifact_id: artifactId,
		kind: 'host',
		analyzer: `analyzer-${id}`,
		stage,
		state,
		attempts: 1,
		max_attempts: 3,
		log_count: 0,
		reruns: 0,
		error_code: null,
		skip_reason: null,
		canceled_by: null,
		error_message: null,
		gaps: [],
		detonation_end: null,
		cached_from_job_id: null,
		machine_id: null,
		started_on: null,
		completed_on: null,
		progress: [],
		...extra
	};
}

function tree(jobs: TaskJob[]): TaskTree {
	return {
		task_id: 1,
		root_artifact_id: 1,
		artifacts: [artifact(1, 'sample.exe'), artifact(2, 'payload.dll')],
		edges: [],
		jobs,
		gaps: []
	};
}

describe('taskJobViews', () => {
	it('puts failures first, then running, waiting and finished jobs', () => {
		const views = taskJobViews(
			tree([
				job(1, 1, 'completed'),
				job(2, 1, 'blocked'),
				job(3, 2, 'failed'),
				job(4, 1, 'running'),
				job(5, 2, 'ready')
			])
		);
		expect(views.map((v) => v.state)).toEqual([
			'failed',
			'running',
			'ready',
			'blocked',
			'completed'
		]);
	});

	it('orders jobs in the same state by stage, then id', () => {
		const views = taskJobViews(
			tree([
				job(3, 1, 'completed', 'dynamic'),
				job(2, 1, 'completed', 'static'),
				job(1, 1, 'completed', 'dynamic')
			])
		);
		expect(views.map((v) => v.id)).toEqual([2, 1, 3]);
	});

	it('names the file each job analysed and its error', () => {
		const [v] = taskJobViews(
			tree([
				job(1, 2, 'failed', 'static', {
					error_code: 'timeout',
					error_message: 'no response after 120s',
					attempts: 3
				})
			])
		);
		expect(v).toMatchObject({
			target: 'payload.dll',
			targetId: 2,
			note: 'Did not finish in time: no response after 120s',
			attempts: 3,
			maxAttempts: 3
		});
	});

	it('carries the number of stored logs', () => {
		const [v] = taskJobViews(tree([job(1, 1, 'completed', 'static', { log_count: 2 })]));
		expect(v.logCount).toBe(2);
	});

	it('falls back to the artifact id for a file missing from the tree', () => {
		const [v] = taskJobViews(tree([job(1, 99, 'completed')]));
		expect(v.target).toBe('artifact #99');
	});

	it('measures duration only once a job has started and finished', () => {
		const views = taskJobViews(
			tree([
				job(1, 1, 'completed', 'static', {
					started_on: '2026-11-29T14:02:00Z',
					completed_on: '2026-11-29T14:02:42Z'
				}),
				job(2, 1, 'running', 'static', { started_on: '2026-11-29T14:02:00Z' })
			])
		);
		expect(views.find((v) => v.id === 1)?.durationMs).toBe(42_000);
		expect(views.find((v) => v.id === 2)?.durationMs).toBeNull();
	});
});

describe('jobSummary', () => {
	it('counts failed, running, waiting and finished jobs', () => {
		const states: JobState[] = [
			'failed',
			'running',
			'ready',
			'blocked',
			'completed',
			'cached',
			'skipped',
			'canceled'
		];
		expect(jobSummary(states.map((state) => ({ state })))).toEqual({
			total: 8,
			failed: 1,
			running: 1,
			waiting: 2,
			finished: 4
		});
	});
});

describe('jobSubject', () => {
	const name = (n: string) => (n === 'cape-monitor' ? 'CAPE Monitor' : n);
	const run: TaskTree = {
		...tree([]),
		edges: [
			{
				parent_artifact_id: 1,
				child_artifact_id: 3,
				relation: 'telemetry',
				name: 'capelogs',
				source_job_id: 1,
				source_plugin: 'cape-monitor'
			}
		]
	};

	it('leaves out the sample itself', () => {
		expect(jobSubject({ target: 'sample.exe', targetId: 1 }, run, name)).toBeNull();
	});

	it('names the plugin that made a recording, and any other file by its name', () => {
		expect(jobSubject({ target: 'capelogs', targetId: 3 }, run, name)).toBe('CAPE Monitor');
		expect(jobSubject({ target: 'payload.dll', targetId: 2 }, run, name)).toBe('payload.dll');
	});
});
