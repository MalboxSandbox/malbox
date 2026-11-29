import type { ListTasksParams } from '#lib/api/tasks.ts';
import type { Platform, TaskStatus } from '#lib/api/types.ts';

/** Every task status the task list API filters on. */
export const TASK_STATUSES: readonly TaskStatus[] = [
	'pending',
	'running',
	'completed',
	'failed',
	'canceled'
];

const PLATFORMS: readonly Platform[] = ['windows', 'linux'];

/**
 * Submissions list filters, mirrored in the page URL
 * (`?status=a,b&platform=&owner=&tag=&from=YYYY-MM-DD&to=YYYY-MM-DD`).
 */
export interface SubmissionFilters {
	statuses: TaskStatus[];
	platform: Platform | null;
	owner: string;
	tag: string;
	/** First local calendar day included, `YYYY-MM-DD`, or empty. */
	from: string;
	/** Last local calendar day included, `YYYY-MM-DD`, or empty. */
	to: string;
}

const DAY = /^\d{4}-\d{2}-\d{2}$/;

function day(value: string | null): string {
	return value && DAY.test(value) ? value : '';
}

/** Reads filters from a URL query, dropping unknown or malformed values. */
export function parseSubmissionFilters(params: URLSearchParams): SubmissionFilters {
	const statuses = (params.get('status') ?? '')
		.split(',')
		.filter((s): s is TaskStatus => (TASK_STATUSES as readonly string[]).includes(s));
	const platform = params.get('platform');
	return {
		statuses: TASK_STATUSES.filter((s) => statuses.includes(s)),
		platform: PLATFORMS.includes(platform as Platform) ? (platform as Platform) : null,
		owner: params.get('owner')?.trim() ?? '',
		tag: params.get('tag')?.trim() ?? '',
		from: day(params.get('from')),
		to: day(params.get('to'))
	};
}

/** Serializes filters to a URL query string (with leading `?`, or empty). */
export function submissionFiltersQuery(filters: SubmissionFilters): string {
	const params = new URLSearchParams();
	if (filters.statuses.length > 0) params.set('status', filters.statuses.join(','));
	if (filters.platform) params.set('platform', filters.platform);
	if (filters.owner.trim()) params.set('owner', filters.owner.trim());
	if (filters.tag.trim()) params.set('tag', filters.tag.trim());
	if (day(filters.from)) params.set('from', filters.from);
	if (day(filters.to)) params.set('to', filters.to);
	const qs = params.toString();
	return qs ? `?${qs}` : '';
}

function localDayStart(value: string, offsetDays = 0): Date {
	const [y, m, d] = value.split('-').map(Number);
	return new Date(y, m - 1, d + offsetDays);
}

/** Maps filters to task list API query parameters. */
export function toListTasksParams(
	filters: SubmissionFilters
): Omit<ListTasksParams, 'cursor' | 'limit'> {
	const params: Omit<ListTasksParams, 'cursor' | 'limit'> = {};
	if (filters.statuses.length > 0) params.status = filters.statuses.join(',');
	if (filters.platform) params.platform = filters.platform;
	if (filters.owner.trim()) params.owner = filters.owner.trim();
	if (filters.tag.trim()) params.tag = filters.tag.trim();
	if (day(filters.from)) params.after = localDayStart(filters.from).toISOString();
	if (day(filters.to)) {
		// Inclusive end of the local day: one millisecond before the next midnight.
		params.before = new Date(localDayStart(filters.to, 1).getTime() - 1).toISOString();
	}
	return params;
}

/** Number of filters set beyond the defaults. */
export function activeFilterCount(filters: SubmissionFilters): number {
	return [
		filters.statuses.length > 0,
		filters.platform !== null,
		filters.owner.trim() !== '',
		filters.tag.trim() !== '',
		filters.from !== '' || filters.to !== ''
	].filter(Boolean).length;
}
