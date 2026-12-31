import { describe, expect, it } from 'vitest';
import {
	combinedIncomplete,
	gapCount,
	gapReportKey,
	gappedArtifacts,
	gappedSections,
	groupGaps
} from './gaps.ts';
import type { ReportSectionView } from './model.ts';
import type { TaskArtifact, TaskGap, TaskJob, TaskTree } from '#lib/api/types.ts';

const timeLimit = (plugin: string, extra: Partial<TaskGap> = {}): TaskGap =>
	({
		kind: 'gap',
		code: 'time_limit',
		message: 'Stopped early',
		plugin,
		artifact_id: 1,
		...extra
	}) as TaskGap;

describe('groupGaps', () => {
	it('puts gaps with one reason and one setting together, in first-seen order', () => {
		const groups = groupGaps([
			timeLimit('capa', { setting: 'timeout' }),
			{ kind: 'job_failed', code: 'tool_failed', message: 'boom', plugin: 'floss' },
			timeLimit('floss', { setting: 'timeout' }),
			timeLimit('yara', { setting: 'scan_timeout' })
		]);
		expect(groups.map((g) => [g.label, g.setting, g.gaps.map((x) => x.plugin)])).toEqual([
			['Time limit reached', 'timeout', ['capa', 'floss']],
			['Tool failed', null, ['floss']],
			['Time limit reached', 'scan_timeout', ['yara']]
		]);
	});

	it('keeps one code of two kinds apart', () => {
		const groups = groupGaps([
			{ kind: 'job_failed', code: 'tool_failed', message: '' },
			{ kind: 'gap', code: 'tool_failed', message: '' }
		]);
		expect(groups).toHaveLength(2);
	});
});

describe('gapCount', () => {
	it('counts in what the gap is about', () => {
		expect(gapCount(timeLimit('capa', { count: 1200 }))).toBe('1,200 affected');
		expect(gapCount({ kind: 'job_failed', code: 'timeout', message: 'slow', count: 3 })).toBe(
			'3 jobs'
		);
		expect(gapCount({ kind: 'canceled', code: 'user', message: 'x', count: 2 })).toBe('2 files');
	});

	it('is silent for a single job and when the message has the number', () => {
		expect(gapCount({ kind: 'job_failed', code: 'timeout', message: 'slow', count: 1 })).toBeNull();
		expect(gapCount(timeLimit('x', { count: 3, message: '3 uploads were cut' }))).toBeNull();
		expect(gapCount(timeLimit('x', { count: 1200, message: '1,200 events' }))).toBeNull();
		expect(gapCount(timeLimit('x', { count: 3, message: 'after 30 s' }))).toBe('3 affected');
	});
});

function section(id: string, extra: Partial<ReportSectionView> = {}): ReportSectionView {
	const pluginKey = extra.pluginKey ?? 'static';
	return {
		id,
		anchor: `${pluginKey}-${id}`,
		title: id,
		pluginName: 'static',
		pluginKey,
		source: '',
		by: '',
		sourceId: null,
		collapsed: false,
		blocks: [],
		omitted: 0,
		children: [],
		artifacts: [],
		...extra
	};
}

describe('gappedSections', () => {
	const child = section('rules', { sourceId: 'capa' });
	const sections = [
		section('caps', { sourceId: 'capa', children: [child] }),
		section('caps2', { sourceId: 'capa' }),
		section('strings', { sourceId: 'floss' }),
		section('strings', { sourceId: 'floss', pluginKey: 'static@7' })
	];
	const marked = (gap: Partial<TaskGap>) => [
		...gappedSections([timeLimit('static', gap)], sections, 1).keys()
	];

	it('marks the named section only, nested ones included', () => {
		expect(marked({ section: 'caps2', source: 'capa' })).toEqual(['static-caps2']);
		expect(marked({ section: 'rules' })).toEqual(['static-rules']);
	});

	it('marks every top-level section of a source', () => {
		expect(marked({ source: 'capa' })).toEqual(['static-caps', 'static-caps2']);
	});

	it('goes by the file the report is about', () => {
		expect(marked({ section: 'strings' })).toEqual(['static-strings']);
		expect(marked({ section: 'strings', artifact_id: 7 })).toEqual(['static@7-strings']);
		expect(marked({ section: 'strings', artifact_id: 8 })).toEqual([]);
	});

	it('marks nothing for a gap that names neither', () => {
		expect(marked({})).toEqual([]);
	});
});

describe('gapReportKey', () => {
	it('is null for work that left no report', () => {
		expect(
			gapReportKey({ kind: 'job_failed', code: 'timeout', message: '', plugin: 'capa' }, 1)
		).toBeNull();
	});
});

describe('gappedArtifacts', () => {
	it('finds the files behind a gap that stands for several', () => {
		const job = (artifact_id: number, analyzer: string, extra: Partial<TaskJob>) =>
			({ artifact_id, analyzer, ...extra }) as TaskJob;
		const file = (id: number, extra: Partial<TaskArtifact>) => ({ id, ...extra }) as TaskArtifact;
		const tree: TaskTree = {
			task_id: 1,
			root_artifact_id: 1,
			edges: [],
			artifacts: [
				file(5, { state: 'dropped', drop_reason: 'max_depth' }),
				file(6, { state: 'dropped', drop_reason: 'discarded' })
			],
			jobs: [
				job(2, 'capa', { state: 'failed', error_code: 'timeout' }),
				job(3, 'capa', { state: 'failed', error_code: 'timeout' }),
				job(4, 'capa', { state: 'failed', error_code: 'internal' }),
				job(4, 'yara', { state: 'failed', error_code: 'timeout' })
			],
			gaps: [
				timeLimit('floss', { artifact_id: 9 }),
				{ kind: 'job_failed', code: 'timeout', message: '', count: 2, plugin: 'capa' },
				{ kind: 'artifact_dropped', code: 'max_depth', message: '', count: 2 }
			]
		};
		expect([...gappedArtifacts(tree)].sort()).toEqual([2, 3, 5, 9]);
	});
});

describe('combinedIncomplete', () => {
	const runs = [
		{ id: 1, partial: false },
		{ id: 2, partial: true }
	];

	it('goes by the runs the results come from', () => {
		expect(combinedIncomplete(runs, new Set([1]))).toBe(false);
		expect(combinedIncomplete(runs, new Set([1, 2]))).toBe(true);
	});

	it('is so without any complete run', () => {
		expect(combinedIncomplete([runs[1]], new Set())).toBe(true);
		expect(combinedIncomplete([], new Set())).toBe(false);
	});
});
