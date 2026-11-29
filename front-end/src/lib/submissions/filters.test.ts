import { describe, it, expect } from 'vitest';
import {
	activeFilterCount,
	parseSubmissionFilters,
	submissionFiltersQuery,
	toListTasksParams
} from './filters';

describe('submission filters', () => {
	it('round-trips through the URL query', () => {
		const qs =
			'?status=running,pending&platform=linux&owner=alice&tag=apt&from=2026-01-02&to=2026-01-03';
		const filters = parseSubmissionFilters(new URLSearchParams(qs));
		expect(filters).toEqual({
			statuses: ['pending', 'running'],
			platform: 'linux',
			owner: 'alice',
			tag: 'apt',
			from: '2026-01-02',
			to: '2026-01-03'
		});
		expect(parseSubmissionFilters(new URLSearchParams(submissionFiltersQuery(filters)))).toEqual(
			filters
		);
		expect(activeFilterCount(filters)).toBe(5);
	});

	it('drops unknown and malformed values', () => {
		const filters = parseSubmissionFilters(
			new URLSearchParams('?status=bogus&platform=mac&from=yesterday')
		);
		expect(filters).toEqual({
			statuses: [],
			platform: null,
			owner: '',
			tag: '',
			from: '',
			to: ''
		});
		expect(submissionFiltersQuery(filters)).toBe('');
		expect(toListTasksParams(filters)).toEqual({});
	});

	it('maps to task list API params with an inclusive local date range', () => {
		const params = toListTasksParams(
			parseSubmissionFilters(
				new URLSearchParams('?status=completed&tag=x&from=2026-03-01&to=2026-03-01')
			)
		);
		expect(params.status).toBe('completed');
		expect(params.tag).toBe('x');
		expect(params.after).toBe(new Date(2026, 2, 1).toISOString());
		expect(new Date(params.before!).getTime()).toBe(new Date(2026, 2, 2).getTime() - 1);
	});
});
