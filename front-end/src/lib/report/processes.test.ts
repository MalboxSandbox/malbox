import { describe, expect, it } from 'vitest';
import {
	behaviours,
	buildProcessGraph,
	formatTime,
	parseDestination,
	parseTime,
	processCount,
	runsAs,
	type ProcessGraph
} from './processes.ts';
import { DEMO_TREE, repeatedTree } from './processes.fixture.ts';

const node = (g: ProcessGraph, id: string) => g.nodes.find((n) => n.id === id)!;
const edge = (g: ProcessGraph, from: string, to: string) =>
	g.edges.find((e) => e.from === from && e.to === to);

describe('buildProcessGraph', () => {
	const demo = buildProcessGraph(DEMO_TREE, {
		sampleName: 'invoice_2026_05.exe',
		techniques: new Map([['T1059.001', 'PowerShell']])
	});

	it('reads processes, the processes they act on and destinations', () => {
		expect(demo.nodes.map((n) => [n.id, n.name, n.kind])).toEqual([
			['3312', 'invoice_2026_05.exe', 'app'],
			['4120', 'svchost.exe', 'app'],
			['2264', 'explorer.exe', 'sys'],
			['4388', 'powershell.exe', 'shell'],
			['4396', 'conhost.exe', 'sys'],
			['680', 'lsass.exe', 'sys'],
			['203.0.113.42:443', '203.0.113.42:443', 'net'],
			['198.51.100.7:80', '198.51.100.7:80', 'net']
		]);
		expect(processCount(demo)).toBe('6 processes, 4 with findings');
	});

	it('tells starting a process from acting on one', () => {
		expect(edge(demo, '3312', '4120')).toMatchObject({ action: null, time: 2.9 });
		expect(edge(demo, '4120', '2264')).toMatchObject({ action: 'inject', verb: 'Injected' });
		expect(edge(demo, '4120', '680')).toMatchObject({ action: 'cred', verb: 'Credential dump' });
		expect(edge(demo, '2264', '203.0.113.42:443')).toMatchObject({ action: 'c2' });
		expect(edge(demo, '4388', '198.51.100.7:80')).toMatchObject({ action: 'download' });
	});

	it('lists each technique of a process once, with what it was done to', () => {
		const svchost = node(demo, '4120');
		expect(svchost.findings.map((f) => [f.label, f.target, f.technique])).toEqual([
			['Credential dump', 'lsass.exe', 'T1003.001'],
			['Code injection', 'explorer.exe', null],
			['Persistence', 'HKCU\\...\\Run\\Updater', 'T1547.001'],
			['Dropped', null, null]
		]);
		expect(svchost.files).toEqual(['lsass_680.dmp']);
		expect(node(demo, '3312').findings).toMatchObject([
			{ label: 'Packed', technique: 'T1027.002' }
		]);
		expect(node(demo, '4388').findings).toMatchObject([
			{ kind: 'hidden', label: 'Hidden window, policy bypass', technique: 'T1059.001' },
			{ kind: 'download', technique: 'T1105' }
		]);
	});

	it('names a script host by its technique when nothing on its command line hides', () => {
		const g = buildProcessGraph(
			[
				{
					label: 'powershell.exe (PID 1)',
					meta: { technique: 'T1059.001', commandline: 'powershell.exe -File a.ps1' }
				}
			],
			{ techniques: new Map([['T1059.001', 'PowerShell']]) }
		);
		expect(node(g, '1').findings).toMatchObject([{ kind: 'other', label: 'PowerShell' }]);
	});

	it('does not count ordinary contact as a finding', () => {
		const g = buildProcessGraph(
			[
				{
					label: 'a.bin.exe (PID 1)',
					children: [
						{ label: 'DNS lookup -> example.com' },
						{ label: 'Connection -> 192.0.2.1:443', meta: { timestamp: '+2s' } },
						{ label: 'Connection -> 192.0.2.2:443' },
						{ label: 'Connection -> 192.0.2.3:443', meta: { severity: 'suspicious' } }
					]
				}
			],
			{ sampleName: 'a.bin' }
		);
		expect(node(g, '1').findings).toMatchObject([
			{ label: 'Connection', target: '192.0.2.3:443', severity: 'suspicious' }
		]);
		expect(node(g, 'example.com').contact).toBe('DNS lookup');
		expect(node(g, '192.0.2.1:443')).toMatchObject({ contact: 'Connection', quiet: false });
		expect(node(g, '192.0.2.3:443').contact).toBeNull();
		expect(edge(g, '1', '192.0.2.1:443')).toMatchObject({ verb: 'Connection', time: 2 });
	});

	it('gives a node one icon per kind of behaviour', () => {
		const finding = { target: null, technique: null };
		expect(
			behaviours([
				{ ...finding, kind: 'persist', severity: 'malicious', label: 'Service' },
				{ ...finding, kind: 'c2', severity: 'suspicious', label: 'Beacon' },
				{ ...finding, kind: 'persist', severity: 'suspicious', label: 'Run key' },
				{ ...finding, kind: 'c2', severity: 'suspicious', label: 'Beacon' },
				{ ...finding, kind: 'other', severity: null, label: 'Opened a window' }
			])
		).toEqual([
			{ kind: 'persist', severity: 'malicious', title: 'Service. Run key' },
			{ kind: 'c2', severity: 'suspicious', title: 'Beacon' }
		]);
	});

	it('marks the sample, what was there before it and what did nothing', () => {
		expect(demo.nodes.filter((n) => n.sample).map((n) => n.id)).toEqual(['3312']);
		expect(demo.nodes.filter((n) => n.outside).map((n) => n.name)).toEqual([
			'explorer.exe',
			'lsass.exe'
		]);
		expect(demo.nodes.filter((n) => n.quiet).map((n) => n.name)).toEqual(['conhost.exe']);
	});

	it('keeps the times, the end and the parent outside the tree', () => {
		expect(node(demo, '3312')).toMatchObject({
			time: 0,
			ended: 3.4,
			parent: { name: 'explorer.exe', pid: '1840' }
		});
		expect(node(demo, '4120').ended).toBe('running');
		expect(demo.end).toBe(64.3);
		expect(demo.events).toHaveLength(9);
		expect(demo.events.at(-1)!.label).toBe('explorer.exe: C2 beacon to 203.0.113.42:443');
	});

	it('shows a tree of names and paths without making findings up', () => {
		const g = buildProcessGraph([
			{
				label: 'a.exe (PID 1)',
				meta: { path: 'C:\\a.exe' },
				children: [{ label: 'b.exe (PID 2) [injected]' }, { label: 'c.exe (PID 3)' }]
			}
		]);
		expect(node(g, '1').findings).toMatchObject([{ label: 'Code injection', target: 'b.exe' }]);
		expect(node(g, '2').findings).toEqual([]);
		expect(node(g, '3').quiet).toBe(true);
		expect(g.events).toEqual([]);
		expect(g.nodes.every((n) => n.time === null && n.verdict === null)).toBe(true);
	});

	it('links an action to a process elsewhere in the tree instead of adding it twice', () => {
		const g = buildProcessGraph(
			[
				{
					label: 'explorer.exe (PID 10)',
					children: [
						{
							label: 'bad.exe (PID 20)',
							children: [{ label: 'credential dump -> lsass.exe (PID 680)' }]
						}
					]
				},
				{ label: 'services.exe (PID 5)', children: [{ label: 'lsass.exe (PID 680)' }] }
			],
			{ sampleName: 'BAD.exe' }
		);
		expect(g.nodes.filter((n) => n.name === 'lsass.exe')).toHaveLength(1);
		expect(edge(g, '5', '680')).toMatchObject({ action: null });
		expect(edge(g, '20', '680')).toMatchObject({ action: 'cred' });
		expect(g.nodes.filter((n) => n.outside).map((n) => n.id)).toEqual(['10', '5', '680']);
	});

	it('marks the sample under the name it runs under', () => {
		const g = buildProcessGraph(
			[
				{
					label: 'my_file__1_.bin.exe (PID 1)',
					children: [{ label: 'child.exe (PID 2)' }]
				},
				{ label: 'svchost.exe (PID 3)' }
			],
			{ sampleName: 'my file (1).bin' }
		);
		expect(g.nodes.map((n) => [n.id, n.sample, n.outside])).toEqual([
			['1', true, false],
			['2', false, false],
			['3', false, true]
		]);
		expect(runsAs('SETUP.EXE', 'setup.exe')).toBe(true);
		expect(runsAs(`${'a'.repeat(100)}.exe`, 'a'.repeat(150))).toBe(true);
		expect(runsAs('invoice2.exe', 'invoice')).toBe(false);
		expect(runsAs('invoice.exe', 'invoice.dll')).toBe(false);
		expect(runsAs('anything.exe', '')).toBe(false);
	});

	it('counts ISO times from the first event', () => {
		const g = buildProcessGraph([
			{
				label: 'a.exe (PID 1)',
				meta: { timestamp: '2026-11-29T14:02:00Z', ended: '2026-11-29T14:02:09Z' },
				children: [{ label: 'b.exe (PID 2)', meta: { timestamp: '2026-11-29T14:02:02.500Z' } }]
			}
		]);
		expect(g.nodes.map((n) => [n.time, n.ended])).toEqual([
			[0, 9],
			[2.5, null]
		]);
		expect(edge(g, '1', '2')!.time).toBe(2.5);
		expect(g.end).toBe(2.5);
	});

	it('keeps a reused PID apart and passes unknown metadata on', () => {
		const g = buildProcessGraph([
			{ label: 'a.exe (PID 7)', meta: { injected_base: '0x400000', memory: { rwx: 2 } } },
			{ label: 'b.exe (PID 7)' }
		]);
		expect(g.nodes.map((n) => n.id)).toEqual(['7', '7~2']);
		expect(g.nodes[0].facts).toEqual([{ label: 'Injected base', value: '0x400000' }]);
		expect(g.nodes[0].factGroups).toEqual([
			{ title: 'Memory', facts: [{ label: 'RWX regions', value: '2' }] }
		]);
	});

	it('greys no more than what did nothing', () => {
		const g = buildProcessGraph(repeatedTree(3));
		expect(g.nodes.filter((n) => !n.quiet).map((n) => n.name)).toEqual(['loader.exe']);
	});
});

describe('parseTime', () => {
	it.each([
		['+2.9s', 2.9],
		['T+8.4s', 8.4],
		['12', 12],
		['1m 5s', 65],
		['250ms', 0.25]
	])('reads %s', (text, seconds) => expect(parseTime(text)).toEqual({ seconds, epoch: false }));

	it('leaves other text alone', () => {
		expect(parseTime('Still running')).toBeNull();
		expect(parseTime('')).toBeNull();
		expect(parseTime(null)).toBeNull();
	});
});

it('formats times', () => {
	expect(formatTime(2.9)).toBe('+2.9s');
	expect(formatTime(125)).toBe('+2m 05s');
	expect(formatTime(3661)).toBe('+1h 01m 01s');
});

describe('parseDestination', () => {
	it('names hosts, not files or registry keys', () => {
		expect(parseDestination('http://198.51.100.7/st2.bin')).toMatchObject({
			name: '198.51.100.7:80',
			protocol: 'HTTP'
		});
		expect(parseDestination('https://evil.example:8443')).toMatchObject({
			name: 'evil.example:8443'
		});
		expect(parseDestination('evil.example')).toMatchObject({ name: 'evil.example' });
		expect(parseDestination('[2001:db8::1]:443')).toMatchObject({ name: '[2001:db8::1]:443' });
		expect(parseDestination('HKCU\\...\\Run\\Updater')).toBeNull();
		expect(parseDestination('C:\\Users\\a.txt')).toBeNull();
		expect(parseDestination('payload.dll')).toBeNull();
	});
});
