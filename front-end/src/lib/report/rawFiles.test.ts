import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { ArtifactRelation, JobLog, TaskArtifact, TaskJob, TaskTree } from '#lib/api/types.ts';

const permissions = vi.hoisted(() => new Set<string>());
vi.mock('#lib/stores/auth.svelte.ts', () => ({
	auth: { can: (p: string) => permissions.has(p) }
}));

import { foldFiles, logFiles, telemetryFiles, type RawFile } from './rawFiles';
import { JobLogsLoader } from './jobLogs.svelte';

beforeEach(() => {
	permissions.clear();
	permissions.add('artifact:download');
});

const artifact = (id: number, name: string, relation: ArtifactRelation) =>
	({
		id,
		name,
		relation,
		size_bytes: 10,
		artifact_type: 'archive/gzip',
		mime: 'application/gzip',
		content_url: `/v1/tasks/1/artifacts/${id}/content`
	}) as TaskArtifact;

const edge = (parent: number, child: number, relation: ArtifactRelation, plugin: string) => ({
	parent_artifact_id: parent,
	child_artifact_id: child,
	relation,
	name: null,
	source_job_id: null,
	source_plugin: plugin
});

const job = (id: number, artifact_id: number, log_count: number) =>
	({ id, artifact_id, log_count, analyzer: 'x' }) as TaskJob;

const log = (id: number, job_id: number, plugin: string, name: string, attempt = 1): JobLog => ({
	id,
	job_id,
	plugin,
	name,
	format: 'text',
	size_bytes: 5,
	truncated: false,
	attempt,
	created_on: '2026-12-24T10:00:00Z',
	content_url: `/v1/tasks/1/jobs/${job_id}/logs/${id}/content`
});

/** A detonation (job 1) whose CAPE bundle and recording Behaviour read (jobs 2 and 3). */
function run(jobs: TaskJob[] = [job(1, 1, 2)], task_id = 1): TaskTree {
	return {
		task_id,
		root_artifact_id: 1,
		artifacts: [
			artifact(1, 'sample.exe', 'root'),
			artifact(2, 'cape/logs', 'telemetry'),
			artifact(3, 'rustinel/recording', 'telemetry'),
			artifact(4, 'behaviour/events.ndjson.gz', 'telemetry'),
			artifact(5, 'capture.pcap', 'pcap'),
			artifact(6, 'dropped.dll', 'dropped')
		],
		edges: [
			edge(1, 2, 'telemetry', 'cape'),
			edge(1, 3, 'telemetry', 'rustinel'),
			edge(2, 4, 'telemetry', 'behaviour'),
			edge(1, 5, 'pcap', 'cape'),
			edge(1, 6, 'dropped', 'cape')
		],
		jobs,
		gaps: []
	};
}
const upper = (name: string) => name.toUpperCase();

describe('telemetryFiles', () => {
	it('lists only telemetry, naming the recording a plugin read', () => {
		expect(telemetryFiles(run(), upper).map((f) => [f.name, f.source])).toEqual([
			['cape/logs', 'CAPE'],
			['rustinel/recording', 'RUSTINEL'],
			['behaviour/events.ndjson.gz', 'BEHAVIOUR · CAPE']
		]);
	});

	it('is empty when files may not be downloaded', () => {
		permissions.clear();
		expect(telemetryFiles(run(), upper)).toEqual([]);
	});
});

describe('logFiles', () => {
	it("keeps each plugin's logs together", () => {
		const logs = [
			log(1, 1, 'cape', 'cape_status'),
			log(2, 1, 'rustinel', 'capture_status'),
			log(3, 1, 'cape', 'guest-boot1.log'),
			log(4, 1, 'rustinel', 'guest-boot1.log')
		];
		expect(logFiles(run(), logs, upper).map((f) => [f.name, f.source])).toEqual([
			['cape_status', 'CAPE'],
			['guest-boot1.log', 'CAPE'],
			['capture_status', 'RUSTINEL'],
			['guest-boot1.log', 'RUSTINEL']
		]);
	});

	it('puts the last attempt first and names earlier ones', () => {
		const logs = [log(1, 1, 'cape', 'guest-boot1.log', 1), log(2, 1, 'cape', 'guest-boot1.log', 2)];
		expect(logFiles(run(), logs, upper).map((f) => [f.key, f.source])).toEqual([
			['log-2', 'CAPE'],
			['log-1', 'CAPE · attempt 1']
		]);
	});

	it('goes by the newest log, as a rescan counts attempts from 1 again', () => {
		const logs = [log(1, 1, 'cape', 'a', 2), log(2, 1, 'cape', 'a', 1)];
		expect(logFiles(run(), logs, upper).map((f) => f.source)).toEqual(['CAPE', 'CAPE · attempt 2']);
	});

	it('names the file of a job on another file than the sample', () => {
		const tree = run([job(1, 6, 1)]);
		expect(logFiles(tree, [log(1, 1, 'yara', 'scan.log')], upper)[0].source).toBe(
			'YARA · dropped.dll'
		);
	});
});

describe('foldFiles', () => {
	const files = (n: number) => Array.from({ length: n }, () => ({}) as RawFile);
	it('folds a long list, but never to hide a single row', () => {
		expect(foldFiles(files(9), false)).toHaveLength(9);
		expect(foldFiles(files(10), false)).toHaveLength(8);
		expect(foldFiles(files(10), true)).toHaveLength(10);
	});
});

describe('JobLogsLoader', () => {
	/** Answers with one log per call, or fails while `down`. */
	function api() {
		const state = { down: false, calls: [] as string[] };
		const fetchFn = (async (url: string) => {
			state.calls.push(url);
			if (state.down) return new Response('{}', { status: 500 });
			const jobId = Number(url.match(/jobs\/(\d+)/)![1]);
			return Response.json([log(state.calls.length, jobId, 'cape', 'a')]);
		}) as unknown as typeof fetch;
		return { state, loader: new JobLogsLoader(fetchFn) };
	}

	it('asks only for jobs with logs, and again only when their count changes', async () => {
		const { state, loader } = api();
		await loader.load(run([job(1, 1, 1), job(2, 2, 0)]));
		await loader.load(run([job(1, 1, 1), job(2, 2, 0)]));
		expect(state.calls).toEqual(['/v1/tasks/1/jobs/1/logs']);
		await loader.load(run([job(1, 1, 2), job(2, 2, 1)]));
		expect(state.calls).toHaveLength(3);
		expect(loader.logs).toHaveLength(2);
	});

	it('waits for a retry after a failure', async () => {
		const { state, loader } = api();
		state.down = true;
		await loader.load(run([job(1, 1, 1)]));
		expect([loader.failed, loader.loading]).toEqual([true, false]);
		await loader.load(run([job(1, 1, 1)]));
		expect(state.calls).toHaveLength(1);
		state.down = false;
		await loader.retry(run([job(1, 1, 1)]));
		expect([loader.failed, loader.logs.length]).toEqual([false, 1]);
	});

	it('drops an answer for a run that is no longer open', async () => {
		const { loader } = api();
		const first = loader.load(run([job(1, 1, 1)]));
		await loader.load(run([job(7, 1, 1)], 2));
		await first;
		expect(loader.logs.map((l) => l.job_id)).toEqual([7]);
	});
});
