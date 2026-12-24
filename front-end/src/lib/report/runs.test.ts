import { describe, it, expect } from 'vitest';
import { newestFirst, resolveRunId, runAlert, shownRuns, timeAgo } from './runs';
import type { TaskSummary } from '#lib/api/types.ts';

function run(id: number, day: number, status: TaskSummary['status'] = 'completed'): TaskSummary {
	return {
		id,
		status,
		platform: 'windows',
		plugins: [],
		timeout: 60,
		owner: null,
		tags: null,
		created_on: `2026-01-0${day}T00:00:00Z`,
		started_on: null,
		completed_on: null,
		error_count: 0,
		artifact_count: 0,
		partial: false
	};
}

describe('resolveRunId', () => {
	const tasks = [run(1, 1), run(3, 3, 'failed'), run(2, 2)];

	it('opens the newest run, even one that failed or is still going', () => {
		expect(resolveRunId(tasks, null)).toBe('3');
		expect(resolveRunId([...tasks, run(4, 4, 'running')], null)).toBe('4');
	});

	it('opens the run asked for, and the newest one for a run the sample lacks', () => {
		expect(resolveRunId(tasks, '1')).toBe('1');
		expect(resolveRunId(tasks, 'combined')).toBe('combined');
		expect(resolveRunId(tasks, '99')).toBe('3');
	});

	it('is the combined view without any run', () => {
		expect(resolveRunId([], null)).toBe('combined');
	});
});

describe('shownRuns', () => {
	const runs = newestFirst([1, 2, 3, 4, 5, 6].map((d) => run(d, d)));

	it('folds all but the first few', () => {
		expect(shownRuns(runs, '6').map((r) => r.id)).toEqual([6, 5, 4, 3]);
	});

	it('keeps an older run listed while it is open', () => {
		expect(shownRuns(runs, '1').map((r) => r.id)).toEqual([6, 5, 4, 3, 1]);
	});
});

describe('runAlert', () => {
	it('is silent for a finished run only', () => {
		expect(runAlert('completed')).toBeNull();
		expect(runAlert('pending')).toBe('running');
		expect(runAlert('running')).toBe('running');
		expect(runAlert('failed')).toBe('failed');
		expect(runAlert('canceled')).toBe('canceled');
	});
});

describe('timeAgo', () => {
	it('uses the largest unit that fits', () => {
		const now = Date.parse('2026-01-10T00:00:00Z');
		expect(timeAgo('2026-01-09T23:59:30Z', now)).toBe('just now');
		expect(timeAgo('2026-01-09T13:00:00Z', now)).toBe('11h ago');
		expect(timeAgo('2026-01-07T00:00:00Z', now)).toBe('3d ago');
	});
});
