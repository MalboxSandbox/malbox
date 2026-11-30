import { describe, expect, it } from 'vitest';
import type { PluginReportView, TaskJob, TaskTree } from '#lib/api/types.ts';
import {
	aiSummary,
	networkHosts,
	pluginStages,
	scoreRows,
	signals,
	stageContent,
	findingSources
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
		reruns: 0,
		error_class: null,
		error_message: null,
		cached_from_job_id: null,
		machine_id: null,
		started_on: null,
		completed_on: null,
		progress: [],
		...extra
	};
}

function tree(jobs: TaskJob[]): TaskTree {
	return { task_id: 1, root_artifact_id: 1, artifacts: [], edges: [], jobs };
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

describe('stageContent', () => {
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

	it('lists non-empty sections with their source', () => {
		const { sections } = stageContent([yara, summaryOnly, failed, ai], stages, 'static');
		expect(sections.map((s) => s.title)).toEqual(['Matches', 'strings']);
		expect(sections[0].source).toBe('YARA Scanner v1.4.0');
		expect(sections[0].anchor).toBe('yara-matches');
	});

	it('keeps failed plugins apart and leaves the AI plugin out', () => {
		const { failed: f, sections } = stageContent([yara, failed, ai], stages, 'static');
		expect(f.map((x) => x.pluginName)).toEqual(['config']);
		expect(sections.some((s) => s.pluginName === 'ai')).toBe(false);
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
		const out = signals([p], new Map([['net', 'dynamic']]));
		expect(out.map((s) => [s.severity, s.title, s.sectionTitle, s.stage])).toEqual([
			['malicious', 'Beacons to C2', 'Connections', 'dynamic'],
			['info', 'DNS seen', 'Connections', 'dynamic']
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
		expect(signals([p], new Map())[0]).toMatchObject({
			severity: 'suspicious',
			title: 'Injection imports'
		});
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
