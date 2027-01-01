import { describe, expect, it } from 'vitest';
import type { ArtifactEdge, TaskArtifact, TaskTree } from '#lib/api/types.ts';
import { defaultConfig, emptyRule, toSubmissionParams, type ArtifactRuleConfig } from './config.ts';
import {
	RULE_STARTS,
	clearedCondition,
	conditionText,
	describeConditions,
	foundFiles,
	hasCondition,
	moveRule,
	ruleCounts,
	sizeParts,
	withRuleStart,
	type FoundFile
} from './rules.ts';

const rule = (patch: Partial<ArtifactRuleConfig>) => ({ ...emptyRule(), ...patch });
const file = (patch: Partial<FoundFile>): FoundFile => ({
	name: 'a.exe',
	relation: 'extracted',
	source: 'host-archive-extractor',
	type: 'executable/windows/pe64',
	depth: 1,
	size: 100,
	...patch
});
const matched = (patch: Partial<ArtifactRuleConfig>, f: Partial<FoundFile>) =>
	ruleCounts([rule(patch)], [file(f)]).rules[0];

describe('conditions', () => {
	const r = rule({
		name: ['*.exe', '*.dll'],
		types: ['image/.*', 'foo/bar'],
		relation: ['memdump'],
		source: ['cape-monitor'],
		maxSize: 50 * 1024 * 1024,
		maxDepth: 2,
		requested: false
	});

	it('puts values in plain words, and keeps a pattern of one’s own as written', () => {
		expect(conditionText(r, 'types')).toBe('Images, foo/bar');
		expect(conditionText(r, 'relation')).toBe('Memory dump');
		expect(conditionText(r, 'maxSize')).toBe('50 MB');
		expect(conditionText(r, 'requested')).toBe('No');
		expect(conditionText(emptyRule(), 'name')).toBe('');
		expect(describeConditions(r)).toBe(
			'*.exe, *.dll, Images, foo/bar, Memory dump, from cape-monitor, up to 50 MB, up to 2 levels deep, plugin did not ask'
		);
	});

	it('takes one condition out', () => {
		expect(hasCondition(r, 'requested')).toBe(true);
		expect(hasCondition({ ...r, ...clearedCondition('requested') }, 'requested')).toBe(false);
		expect({ ...r, ...clearedCondition('name') }.name).toEqual([]);
	});

	it('picks a readable size unit', () => {
		expect(sizeParts(10 * 1024)).toEqual({ amount: 10, unit: 'KB' });
		expect(sizeParts(1.5 * 1024 * 1024)).toEqual({ amount: 1.5, unit: 'MB' });
	});
});

describe('withRuleStart', () => {
	const from = (id: string) => RULE_STARTS.find((s) => s.id === id)!;
	const filled = (id: string) => {
		const c = withRuleStart(defaultConfig(), from(id));
		return toSubmissionParams({
			...c,
			artifactRules: c.artifactRules.map((r) => ({ ...r, name: ['*.exe'] }))
		});
	};

	it('adds the rule and sets the files no rule matches', () => {
		expect(filled('analyze')).toEqual({
			artifact_rules: [
				{ match: { name: ['*.exe'] }, action: 'analyze' },
				{ match: {}, action: 'store' }
			]
		});
		expect(filled('run')).toEqual({
			artifact_rules: [
				{ match: { name: ['*.exe'] }, action: 'analyze', detonate: 'submission' },
				{ match: {}, detonate: 'never' }
			]
		});
	});

	it('leaves the other files alone where the start is only about some', () => {
		expect(filled('skip')).toEqual({
			artifact_rules: [{ match: { name: ['*.exe'] }, action: 'discard' }]
		});
	});
});

describe('moveRule', () => {
	it('moves a rule either way', () => {
		const [a, b, c] = ['a', 'b', 'c'].map((name) => rule({ name: [name] }));
		expect(moveRule([a, b, c], 0, 2)).toEqual([b, c, a]);
		expect(moveRule([a, b, c], 2, 1)).toEqual([a, c, b]);
	});
});

describe('foundFiles', () => {
	it('lists what the run found, with the plugin each file came from', () => {
		const artifact = (id: number, relation: string, name: string) =>
			({
				id,
				relation,
				name,
				artifact_type: 'text/plain',
				depth: 1,
				size_bytes: 5
			}) as TaskArtifact;
		const edge = (child: number, name: string, source_plugin: string) =>
			({
				parent_artifact_id: 1,
				child_artifact_id: child,
				relation: 'extracted',
				name,
				source_job_id: null,
				source_plugin
			}) satisfies ArtifactEdge;
		const tree: TaskTree = {
			task_id: 1,
			root_artifact_id: 1,
			artifacts: [artifact(1, 'root', 'a.zip'), artifact(2, 'extracted', 'b.txt')],
			edges: [edge(2, 'c.txt', 'other'), edge(2, 'b.txt', 'host-archive-extractor')],
			jobs: [],
			gaps: []
		};
		expect(foundFiles(tree)).toEqual([
			{
				name: 'b.txt',
				relation: 'extracted',
				source: 'host-archive-extractor',
				type: 'text/plain',
				depth: 1,
				size: 5
			}
		]);
	});
});

describe('ruleCounts', () => {
	it('gives each file to the first rule matching it', () => {
		const files = [file({}), file({ name: 'b.dll' }), file({ name: 'c.png', type: 'image/png' })];
		const rules = [rule({ name: ['*.exe'] }), rule({ types: ['executable/.*'] }), emptyRule()];
		expect(ruleCounts(rules, files)).toEqual({ rules: [1, 1, 0], other: 1 });
	});

	it('matches names as the server does', () => {
		expect(matched({ name: ['*.EXE'] }, { name: 'dir/A.exe' })).toBe(1);
		expect(matched({ name: ['a.exe'] }, { name: 'dir\\a.exe' })).toBe(1);
		expect(matched({ name: ['dir/*'] }, { name: 'dir/sub/a.exe' })).toBe(1);
		expect(matched({ name: ['*.{dll,exe}'] }, {})).toBe(1);
		expect(matched({ name: ['[!b-z].exe'] }, {})).toBe(1);
		expect(matched({ name: ['?'] }, {})).toBe(0);
		expect(matched({ name: ['a+exe'] }, {})).toBe(0);
	});

	it('needs every condition to hold, limits included', () => {
		expect(matched({ relation: ['dropped'] }, {})).toBe(0);
		expect(matched({ source: ['cape-monitor'] }, { source: null })).toBe(0);
		expect(matched({ maxSize: 100, maxDepth: 1 }, {})).toBe(1);
		expect(matched({ maxSize: 99 }, {})).toBe(0);
		expect(matched({ types: ['executable'] }, {})).toBe(0);
	});

	it('counts telemetry only for a rule naming its relation or type', () => {
		const recording = file({
			name: 'rustinel/recording',
			relation: 'telemetry',
			type: 'metadata/sandbox/rustinel-recording'
		});
		const files = [file({}), recording];
		expect(ruleCounts([rule({ maxSize: 1000 })], files)).toEqual({ rules: [1], other: 0 });
		expect(ruleCounts([rule({ name: ['*.dll'] })], files)).toEqual({ rules: [0], other: 1 });
		for (const named of [
			{ relation: ['telemetry' as const] },
			{ types: ['metadata/sandbox/.*'] }
		]) {
			expect(ruleCounts([rule(named)], files)).toEqual({ rules: [1], other: 1 });
		}
	});

	it('gives no number where the run does not tell', () => {
		const asked = rule({ name: ['*.exe'], requested: true });
		const files = [file({}), file({ name: 'b.dll' })];
		expect(ruleCounts([rule({ name: ['*.dll'] }), asked], files)).toEqual({
			rules: [1, null],
			other: null
		});
		expect(ruleCounts([rule({ types: ['('] })], files)).toEqual({ rules: [null], other: null });
	});
});
