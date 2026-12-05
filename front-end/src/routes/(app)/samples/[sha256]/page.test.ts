import { describe, it, expect } from 'vitest';
import { load } from './+page';
import type { SampleOverviewResponse, TaskSummary } from '#lib/api/types.ts';

const sha256 = 'a'.repeat(64);

function task(id: number, status: TaskSummary['status'], created_on: string): TaskSummary {
	return {
		id,
		status,
		platform: 'windows',
		plugins: [],
		timeout: 60,
		owner: null,
		tags: null,
		created_on,
		started_on: null,
		completed_on: null,
		error_count: 0,
		artifact_count: 0,
		partial: false
	};
}

const overview = {
	sample: { sha256 },
	tasks: [task(7, 'completed', '2026-01-01T00:00:00Z'), task(8, 'running', '2026-01-02T00:00:00Z')],
	aggregate: {},
	appearances: []
} as unknown as SampleOverviewResponse;

const fullPlugin = {
	plugin_name: 'strings',
	report: { sections: [{ id: 's', title: 'S', blocks: [] }] },
	synthesized: false,
	failed: false,
	artifacts: []
};
const aggregate = {
	classifications: {},
	indicators: [],
	ttps: [],
	plugin_count: 1,
	report_count: 1
};

type Route = (path: string) => { status: number; body: unknown };

/** Run the loader against `route`, returning its data and every requested path. */
async function runLoad(search: string, route: Route) {
	const calls: string[] = [];
	const fetch = async (input: RequestInfo | URL) => {
		const path = String(input);
		calls.push(path);
		const { status, body } = route(path);
		return new Response(JSON.stringify(body), {
			status,
			headers: { 'content-type': 'application/json' }
		});
	};
	const event = {
		fetch,
		params: { sha256 },
		parent: async () => ({ overview, sha256 }),
		depends: () => {},
		url: new URL(`http://localhost/samples/${sha256}${search}`)
	};
	const data = await load(event as unknown as Parameters<typeof load>[0]);
	return { data: data as Exclude<typeof data, void>, calls };
}

const taskReport = { task: { id: 7 }, aggregate, plugins: [fullPlugin] };
const sampleReport = { sample: { sha256 }, aggregate, plugins: [fullPlugin] };

describe('sample page load', () => {
	it('loads the latest completed run with report outlines in one request', async () => {
		const { data, calls } = await runLoad('', () => ({ status: 200, body: taskReport }));
		expect(calls).toEqual(['/v1/tasks/7/report?include=outline']);
		expect(data.activeRunId).toBe('7');
		expect(data.activeRun).toEqual(taskReport);
		expect(data.report).toEqual(taskReport);
		expect(data.plugins).toEqual([fullPlugin]);
	});

	it('loads the combined view from the sample report with report outlines in one request', async () => {
		const { data, calls } = await runLoad('?run=combined', () => ({
			status: 200,
			body: sampleReport
		}));
		expect(calls).toEqual([`/v1/samples/${sha256}/report?include=outline`]);
		expect(data.activeRun).toBeNull();
		expect(data.report).toEqual(sampleReport);
		expect(data.plugins).toEqual([fullPlugin]);
	});

	it('falls back to the sample report when the run report fails', async () => {
		const { data, calls } = await runLoad('?run=8', (path) =>
			path.startsWith('/v1/tasks/')
				? { status: 500, body: { error: 'boom' } }
				: { status: 200, body: sampleReport }
		);
		expect(calls).toEqual([
			'/v1/tasks/8/report?include=outline',
			`/v1/samples/${sha256}/report?include=outline`
		]);
		expect(data.activeRun).toBeNull();
		expect(data.report).toEqual(sampleReport);
	});

	it('maps a missing sample report to a 404', async () => {
		await expect(
			runLoad('?run=combined', () => ({ status: 404, body: { error: 'not found' } }))
		).rejects.toMatchObject({ status: 404 });
	});
});
