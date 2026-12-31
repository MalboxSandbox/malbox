import { describe, expect, it } from 'vitest';
import type { Indicator, PluginReportView, TaskJob, TaskTree, Ttp } from '#lib/api/types.ts';
import {
	aiSummary,
	flattenSections,
	networkHosts,
	pluginStages,
	pluginTabs,
	scoreRows,
	shownLabel,
	signals,
	sourcesByPlugin,
	tabContent,
	tabSources,
	findingTabSources,
	shownFindings,
	producerSources,
	toggleShown,
	findingSources,
	type PluginView
} from './model';
import { groupByTactic, tacticOf } from './tactics';

function plugin(name: string, extra: Partial<PluginReportView> = {}): PluginReportView {
	return {
		plugin_name: name,
		synthesized: false,
		artifacts: [],
		report: { schema_version: 1, plugin: { id: name, version: '1.0.0' } },
		...extra
	};
}

function job(analyzer: string, extra: Partial<TaskJob> = {}): TaskJob {
	return {
		id: 1,
		artifact_id: 1,
		kind: 'host',
		analyzer,
		stage: 'static',
		state: 'completed',
		attempts: 1,
		max_attempts: 1,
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
	return { task_id: 1, root_artifact_id: 1, artifacts: [], edges: [], jobs, gaps: [] };
}

describe('pluginStages', () => {
	it('uses the stage of the plugin’s own job', () => {
		const stages = pluginStages(
			[plugin('yara'), plugin('net')],
			tree([job('yara'), job('net', { stage: 'dynamic' })])
		);
		expect(stages.get('yara')).toBe('static');
		expect(stages.get('net')).toBe('dynamic');
	});

	it('puts a plugin without a job in dynamic when the run detonated', () => {
		const stages = pluginStages(
			[plugin('procmon')],
			tree([job('win10', { kind: 'detonation', stage: 'dynamic' })])
		);
		expect(stages.get('procmon')).toBe('dynamic');
	});

	it('trusts the plugin type when it is known', () => {
		const t = tree([job('win10', { kind: 'detonation', stage: 'dynamic' })]);
		const types = new Map([
			['archive', 'host' as const],
			['procmon', 'guest' as const]
		]);
		const stages = pluginStages([plugin('archive'), plugin('procmon')], t, types);
		expect(stages.get('archive')).toBe('static');
		expect(stages.get('procmon')).toBe('dynamic');
	});

	it('falls back to static without a tree', () => {
		expect(pluginStages([plugin('x')], null).get('x')).toBe('static');
	});
});

describe('tabContent', () => {
	const yara = plugin('yara', {
		report: {
			schema_version: 1,
			plugin: { id: 'yara', version: '1.4.0', display_name: 'YARA Scanner' },
			sections: [
				{ id: 'matches', title: 'Matches', blocks: [{ type: 'markdown', text: 'x' }] },
				{ id: 'empty', title: 'Empty', blocks: [] }
			]
		}
	});
	const summaryOnly = plugin('strings', {
		report: { schema_version: 1, plugin: { id: 'strings', version: '2' }, summary: 'Nothing' }
	});
	const failed = plugin('config', { failed: true, report: null });
	const ai = plugin('ai', { synthesized: true });
	const stages = pluginStages([yara, summaryOnly, failed, ai], null);

	it('lists non-empty sections by topic, a summary-only plugin under File summary', () => {
		const { topics } = tabContent([yara, summaryOnly, failed, ai], stages, 'static');
		expect(topics.map((t) => [t.label, t.sections.map((s) => s.title)])).toEqual([
			['File summary', ['strings']],
			['YARA Scanner', ['Matches']]
		]);
		expect(topics[1].sections[0]).toMatchObject({
			source: 'YARA Scanner v1.4.0',
			by: 'YARA Scanner',
			anchor: 'yara-matches'
		});
	});

	it('lists failed plugins and leaves the AI plugin out', () => {
		const { topics, failed: f } = tabContent([yara, failed, ai], stages, 'static');
		expect(f.map((x) => x.pluginName)).toEqual(['config']);
		expect(topics.flatMap((t) => t.sections).some((s) => s.pluginName === 'ai')).toBe(false);
	});

	it('orders topics: well-known ones, then others as they appear, diagnostics last', () => {
		const section = (id: string, topic?: string) => ({
			id,
			title: id,
			topic,
			blocks: [{ type: 'markdown' as const, text: id }]
		});
		const a = plugin('a', {
			report: {
				schema_version: 3,
				plugin: { id: 'a', version: '1' },
				sections: [
					section('warn', 'diagnostics'),
					section('custom', 'my_findings'),
					section('imp', 'imports'),
					section('loose')
				]
			}
		});
		const b = plugin('b', {
			report: {
				schema_version: 3,
				plugin: { id: 'b', version: '1' },
				sections: [section('hdr', 'structure'), section('imp2', 'imports')]
			}
		});
		const { topics } = tabContent([a, b], new Map(), 'static');
		expect(topics.map((t) => [t.label, t.sections.map((s) => s.id)])).toEqual([
			['File structure', ['hdr']],
			['Imports & libraries', ['imp', 'imp2']],
			['My findings', ['custom']],
			['a', ['loose']],
			['Diagnostics', ['warn']]
		]);
		expect(topics[1].anchor).toBe('topic-imports');
	});

	const pe = plugin('pe', {
		report: {
			schema_version: 3,
			plugin: { id: 'pe', version: '1' },
			views: [
				{ id: 'imports', title: 'Imports', icon: 'list' },
				{ id: 'unused', title: 'Unused' }
			],
			sections: [
				{
					id: 'headers',
					title: 'Headers',
					blocks: [],
					children: [
						{
							id: 'dos',
							title: 'DOS',
							children: [{ id: 'stub', title: 'Stub', omitted_blocks: 1 }]
						},
						{ id: 'nothing', title: 'Nothing', blocks: [] }
					]
				},
				{ id: 'iat', title: 'IAT', view: 'imports', omitted_blocks: 2 },
				{ id: 'lost', title: 'Undeclared view', view: 'missing', omitted_blocks: 1 }
			]
		}
	});
	const peStages = new Map([['pe', 'static' as const]]);

	it('keeps sections whose only content is nested or left out of an outline', () => {
		const { topics } = tabContent([pe], peStages, 'static');
		expect(topics[0].sections.map((s) => s.title)).toEqual(['Headers', 'Undeclared view']);
		expect(flattenSections(topics).map((s) => [s.anchor, s.omitted])).toEqual([
			['pe-headers', 0],
			['pe-dos', 0],
			['pe-stub', 1],
			['pe-lost', 1]
		]);
	});

	it('moves sections to the views their plugin declares', () => {
		expect(pluginTabs([pe])).toEqual([
			{ id: 'p:pe:imports', label: 'Imports', icon: 'list', pluginName: 'pe' }
		]);
		const { topics } = tabContent([pe], peStages, 'p:pe:imports');
		expect(flattenSections(topics).map((s) => s.title)).toEqual(['IAT']);
		expect(tabContent([pe], peStages, 'dynamic')).toEqual({ topics: [], failed: [] });
	});
});

describe('run-data reports', () => {
	it('keeps one plugin’s reports on several bundles apart, in the dynamic tab', () => {
		const behaviour = (artifactId: number, artifactLabel: string) => ({
			...plugin('behaviour-detector', {
				report: {
					schema_version: 1,
					plugin: { id: 'behaviour-detector', display_name: 'Behaviour', version: '1' },
					sections: [
						{
							id: 'processes',
							title: 'Processes',
							topic: 'processes',
							blocks: [{ type: 'callout' as const, level: 'warn' as const, text: 'Odd child' }]
						}
					]
				}
			}),
			artifactId,
			artifactLabel
		});
		const views = [behaviour(23, 'CAPE Monitor'), behaviour(25, 'Rustinel Capture')];
		const tree: TaskTree = {
			task_id: 1,
			root_artifact_id: 1,
			artifacts: [],
			edges: [],
			jobs: [job('behaviour-detector', { artifact_id: 23 })],
			gaps: []
		};
		const stages = pluginStages(views, tree, new Map([['behaviour-detector', 'host']]));

		const sections = flattenSections(tabContent(views, stages, 'dynamic').topics);
		expect(sections.map((s) => [s.anchor, s.source, s.pluginKey])).toEqual([
			['behaviour-detector-23-processes', 'Behaviour · CAPE Monitor v1', 'behaviour-detector@23'],
			[
				'behaviour-detector-25-processes',
				'Behaviour · Rustinel Capture v1',
				'behaviour-detector@25'
			]
		]);
		expect(tabContent(views, stages, 'static').topics).toEqual([]);
		expect(signals(views).map((s) => s.anchor)).toEqual([
			'behaviour-detector-23-processes',
			'behaviour-detector-25-processes'
		]);
		expect(scoreRows(views).map((r) => r.key)).toEqual([
			'behaviour-detector@23',
			'behaviour-detector@25'
		]);

		const sources = tabSources(views, tabContent(views, stages, 'dynamic'));
		expect(sources).toEqual([
			{
				key: 'behaviour-detector@23',
				label: 'Behaviour · CAPE Monitor',
				plugin: 'Behaviour',
				input: 'CAPE Monitor',
				sections: 1
			},
			{
				key: 'behaviour-detector@25',
				label: 'Behaviour · Rustinel Capture',
				plugin: 'Behaviour',
				input: 'Rustinel Capture',
				sections: 1
			}
		]);
		expect(tabSources(views, tabContent(views, stages, 'static'))).toEqual([]);
	});
});

describe('plugin filter', () => {
	const source = (key: string, plugin: string, input: string | null = null) => ({
		key,
		label: input ? `${plugin} · ${input}` : plugin,
		plugin,
		input,
		sections: 1
	});
	const sources = [
		source('b@1', 'Behaviour', 'CAPE'),
		source('cape', 'CAPE'),
		source('life', 'Lifecycle'),
		source('b@2', 'Behaviour', 'Rustinel'),
		source('net', 'Network')
	];

	it('lists a plugin that ran twice once', () => {
		expect(sourcesByPlugin(sources).map((g) => [g.plugin, g.sources.map((s) => s.key)])).toEqual([
			['Behaviour', ['b@1', 'b@2']],
			['CAPE', ['cape']],
			['Lifecycle', ['life']],
			['Network', ['net']]
		]);
	});

	it('starts with everything ticked and keeps tab order', () => {
		expect(toggleShown(null, ['life'], sources)).toEqual(['b@1', 'cape', 'b@2', 'net']);
		expect(toggleShown(new Set(['net']), ['cape'], sources)).toEqual(['cape', 'net']);
	});

	it('ticks a half-shown plugin before unticking it', () => {
		expect(toggleShown(new Set(['b@1', 'cape']), ['b@1', 'b@2'], sources)).toEqual([
			'b@1',
			'cape',
			'b@2'
		]);
		expect(toggleShown(null, ['b@1', 'b@2'], sources)).toEqual(['cape', 'life', 'net']);
	});

	it('shows everything again when none or all are kept', () => {
		expect(toggleShown(new Set(['life']), ['life'], sources)).toBeNull();
		expect(toggleShown(new Set(['b@1', 'cape', 'b@2', 'net']), ['life'], sources)).toBeNull();
	});

	it('drops keys the tab does not have', () => {
		expect(toggleShown(new Set(['gone', 'cape']), ['net'], sources)).toEqual(['cape', 'net']);
	});

	it('says what is shown', () => {
		const label = (...keys: string[]) => shownLabel(keys.length ? new Set(keys) : null, sources);
		expect(label()).toBe('All plugins');
		expect(label('cape')).toBe('CAPE');
		expect(label('b@1')).toBe('Behaviour · CAPE');
		expect(label('b@1', 'b@2')).toBe('Behaviour');
		expect(label('b@1', 'cape', 'b@2', 'net')).toBe('All but Lifecycle');
		expect(label('cape', 'net')).toBe('2 of 5 results');
	});
});

describe('signals', () => {
	it('turns callouts into signals by level', () => {
		const p = plugin('net', {
			report: {
				schema_version: 1,
				plugin: { id: 'net', version: '1' },
				sections: [
					{
						id: 'c',
						title: 'Connections',
						blocks: [
							{ type: 'callout', level: 'error', text: 'Beacons to C2' },
							{ type: 'callout', level: 'info', text: 'DNS seen' }
						]
					}
				]
			}
		});
		const out = signals([p]);
		expect(out.map((s) => [s.severity, s.title, s.sectionTitle, s.anchor])).toEqual([
			['malicious', 'Beacons to C2', 'Connections', 'net-c'],
			['info', 'DNS seen', 'Connections', 'net-c']
		]);
	});

	it('explains a bad verdict without callouts with its summary', () => {
		const p = plugin('pe', {
			report: {
				schema_version: 1,
				plugin: { id: 'pe', version: '1' },
				verdict: { classification: 'suspicious' },
				summary: 'Injection imports'
			}
		});
		expect(signals([p])[0]).toMatchObject({
			severity: 'suspicious',
			title: 'Injection imports'
		});
	});

	it('never turns notes into signals', () => {
		const p = plugin('pe', {
			report: {
				schema_version: 2,
				plugin: { id: 'pe', version: '1' },
				sections: [
					{
						id: 's',
						title: 'Strings',
						blocks: [{ type: 'callout', level: 'note', text: 'Output truncated' }]
					}
				]
			}
		});
		expect(signals([p])).toEqual([]);
	});

	it('adds the summary when no callout matches the verdict’s severity', () => {
		const report = (level: 'warn' | 'error') =>
			plugin('pe', {
				report: {
					schema_version: 2,
					plugin: { id: 'pe', version: '1' },
					verdict: { classification: 'malicious' },
					summary: 'Known ransomware',
					sections: [
						{ id: 's', title: 'Imports', blocks: [{ type: 'callout', level, text: 'Odd imports' }] }
					]
				}
			});
		expect(signals([report('warn')]).map((s) => [s.severity, s.title])).toEqual([
			['suspicious', 'Odd imports'],
			['malicious', 'Known ransomware']
		]);
		expect(signals([report('error')]).map((s) => s.title)).toEqual(['Odd imports']);
	});

	it('finds callouts in nested sections under their parent’s source', () => {
		const p = plugin('office', {
			report: {
				schema_version: 3,
				plugin: { id: 'office', version: '1', display_name: 'Office' },
				sources: [{ id: 'olevba' }],
				sections: [
					{
						id: 'macros',
						title: 'Macros',
						source: 'olevba',
						children: [
							{
								id: 'autoopen',
								title: 'AutoOpen',
								blocks: [{ type: 'callout', level: 'error', text: 'Runs on open' }]
							}
						]
					}
				]
			}
		});
		expect(signals([p]).map((s) => [s.title, s.pluginLabel, s.sectionTitle, s.anchor])).toEqual([
			['Runs on open', 'Office · olevba', 'AutoOpen', 'office-autoopen']
		]);
	});

	it('explains each source’s verdict on its own', () => {
		const p = plugin('office', {
			report: {
				schema_version: 2,
				plugin: { id: 'office', version: '1', display_name: 'Office' },
				verdict: { classification: 'malicious' },
				summary: 'Aggregate',
				sources: [
					{
						id: 'olevba',
						display_name: 'olevba',
						verdict: { classification: 'malicious' },
						summary: 'AutoOpen macro'
					},
					{ id: 'rtf', verdict: { classification: 'suspicious' }, summary: 'Odd RTF' },
					{ id: 'xlm', verdict: { classification: 'clean' }, summary: 'Nothing' }
				],
				sections: [
					{
						id: 'macros',
						title: 'Macros',
						source: 'olevba',
						blocks: [{ type: 'callout', level: 'warn', text: 'Shell call' }]
					},
					{
						id: 'rtf-objects',
						title: 'RTF objects',
						source: 'rtf',
						blocks: [{ type: 'callout', level: 'warn', text: 'Embedded OLE' }]
					}
				]
			}
		});
		const out = signals([p]);
		expect(out.map((s) => [s.severity, s.title, s.pluginLabel, s.anchor])).toEqual([
			['suspicious', 'Shell call', 'Office · olevba', 'office-macros'],
			['suspicious', 'Embedded OLE', 'Office · rtf', 'office-rtf-objects'],
			['malicious', 'AutoOpen macro', 'Office · olevba', 'office-macros']
		]);
	});
});

describe('sources', () => {
	const p = plugin('office', {
		report: {
			schema_version: 2,
			plugin: { id: 'office', version: '2', display_name: 'Office' },
			verdict: { classification: 'malicious', score: 80 },
			sources: [
				{
					id: 'olevba',
					display_name: 'oletools olevba',
					version: '0.60',
					verdict: { classification: 'malicious', score: 80 }
				},
				{ id: 'xlm', failed: true }
			],
			sections: [
				{ id: 'a', title: 'Macros', source: 'olevba', blocks: [{ type: 'markdown', text: 'a' }] },
				{ id: 'b', title: 'Overview', blocks: [{ type: 'markdown', text: 'b' }] },
				{
					id: 'c',
					title: 'Keywords',
					source: 'olevba',
					collapsed: true,
					blocks: [{ type: 'markdown', text: 'c' }]
				}
			]
		}
	});

	it('names each section’s source and lists failed sources without sections', () => {
		const { topics, failed } = tabContent([p], new Map([['office', 'static']]), 'static');
		expect(
			topics.map((t) => [t.label, t.sections.map((s) => [s.title, s.source, s.collapsed])])
		).toEqual([
			[
				'oletools olevba',
				[
					['Macros', 'Office · oletools olevba', false],
					['Keywords', 'Office · oletools olevba', true]
				]
			],
			['Office', [['Overview', 'Office v2', false]]]
		]);
		expect(failed).toEqual([
			{
				key: 'office:xlm',
				pluginName: 'office',
				pluginKey: 'office',
				label: 'Office · xlm',
				summary: null
			}
		]);
	});

	it('lists each source under its plugin in the score breakdown', () => {
		expect(scoreRows([p])[0].sources).toEqual([
			{
				id: 'olevba',
				label: 'oletools olevba v0.60',
				classification: 'malicious',
				score: 80,
				failed: false
			},
			{ id: 'xlm', label: 'xlm', classification: null, score: null, failed: true }
		]);
	});
});

describe('helpers', () => {
	it('finds the AI summary', () => {
		const ai = plugin('ai', {
			synthesized: true,
			report: { schema_version: 1, plugin: { id: 'ai', version: '0.3' }, summary: 'Recap' }
		});
		expect(aiSummary([plugin('x'), ai])).toEqual({
			text: 'Recap',
			source: 'ai v0.3',
			pluginName: 'ai'
		});
	});

	it('keeps network hosts once each', () => {
		const hosts = networkHosts([
			{ kind: 'network.domain', value: 'a.example' },
			{ kind: 'network.domain', value: 'a.example' },
			{ kind: 'network.port', value: '443' },
			{ kind: 'host.mutex', value: 'm' },
			{ kind: 'network.ipv4', value: '203.0.113.1' }
		]);
		expect(hosts.map((h) => h.value)).toEqual(['a.example', '203.0.113.1']);
	});

	it('orders the score breakdown worst first, failures last', () => {
		const rows = scoreRows([
			plugin('clean', {
				report: {
					schema_version: 1,
					plugin: { id: 'clean', version: '1' },
					verdict: { classification: 'clean', score: 5 }
				}
			}),
			plugin('broken', { failed: true, report: null }),
			plugin('bad', {
				report: {
					schema_version: 1,
					plugin: { id: 'bad', version: '1' },
					verdict: { classification: 'malicious', score: 90 }
				}
			})
		]);
		expect(rows.map((r) => r.pluginName)).toEqual(['bad', 'clean', 'broken']);
	});

	it('remembers which plugin reported a finding', () => {
		const p = plugin('net', {
			report: {
				schema_version: 1,
				plugin: { id: 'net', version: '1', display_name: 'Network Monitor' },
				indicators: [{ kind: 'network.ipv4', value: '203.0.113.1' }],
				ttps: [{ id: 'T1071.001', name: 'Web Protocols' }]
			}
		});
		const src = findingSources([p]);
		expect(src.indicators.get('203.0.113.1')).toBe('Network Monitor');
		expect(src.ttps.get('T1071.001')).toBe('Network Monitor');
	});

	it('groups techniques by tactic in kill-chain order', () => {
		expect(tacticOf('T1055.012')).toBe('Defense Evasion');
		const groups = groupByTactic([
			{ id: 'T1486', name: 'Impact' },
			{ id: 'T1059.001', name: 'PowerShell' },
			{ id: 'T9999', name: 'Unknown' }
		]);
		expect(groups.map((g) => g.tactic)).toEqual(['Execution', 'Impact', 'Other']);
	});
});

describe('plugin filter on the Artifacts and Indicators tabs', () => {
	const view = (name: string, indicators: { kind: string; value: string }[], ttps: string[]) =>
		({
			plugin_name: name,
			synthesized: false,
			artifacts: [],
			report: {
				plugin: { id: name, display_name: name.toUpperCase() },
				indicators,
				ttps: ttps.map((id) => ({ id, name: id }))
			}
		}) as unknown as PluginView;
	const a = view('a', [{ kind: 'network.domain', value: 'x.example' }], ['T1012']);
	const b = view('b', [{ kind: 'network.ipv4', value: '10.0.0.1' }], []);
	const none = view('c', [], []);

	it('lists the reports that gave indicators or techniques, with how many', () => {
		expect(findingTabSources([a, b, none])).toEqual([
			{ key: 'a', label: 'A', plugin: 'A', input: null, sections: 2 },
			{ key: 'b', label: 'B', plugin: 'B', input: null, sections: 1 }
		]);
	});

	it('keeps what the shown reports gave', () => {
		const indicators = [
			{ kind: 'network.domain', value: 'x.example' },
			{ kind: 'network.ipv4', value: '10.0.0.1' }
		] as Indicator[];
		const ttps = [{ id: 'T1012', name: 'Query Registry' }] as Ttp[];
		expect(shownFindings(indicators, ttps, [a, b], null)).toEqual({ indicators, ttps });
		expect(shownFindings(indicators, ttps, [a, b], new Set(['b']))).toEqual({
			indicators: [indicators[1]],
			ttps: []
		});
	});

	it('counts the files each plugin made', () => {
		expect(producerSources(['x', null, 'y', 'x'], (n) => n.toUpperCase())).toEqual([
			{ key: 'x', label: 'X', plugin: 'X', input: null, sections: 2 },
			{ key: 'y', label: 'Y', plugin: 'Y', input: null, sections: 1 }
		]);
	});
});
