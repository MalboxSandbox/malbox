import { describe, expect, it } from 'vitest';
import type { Indicator, Section } from '#lib/api/types.ts';
import { pluginStages, tabContent, type PluginView } from '#lib/report/model.ts';
import { buildProcessGraph } from '#lib/report/processes.ts';
import { staticAddresses } from './addresses.ts';
import { detections, level } from './detections.ts';
import { writtenFiles } from './files.ts';
import { listState, table, tableBlock } from './fixtures.ts';
import { nearbyStrings } from './nearby.ts';
import { destinations } from './network.ts';
import { isNeeded, tabFindings, withFindingTopics } from './panels.ts';
import { registryValues } from './registry.ts';
import { listRows, shownItems } from './rows.ts';
import { RunInfo } from './run.ts';
import { tableKind } from './tables.ts';

const START = '2026-01-01T10:00:00Z';
const at = (seconds: number) => new Date(Date.parse(START) + seconds * 1000).toISOString();

const TREE = [
	{ label: 'sample.exe (PID 10)', children: [{ label: 'child.exe (PID 11)' }] },
	{ label: 'explorer.exe (PID 20)' }
];

function run(...times: string[]): RunInfo {
	const graph = buildProcessGraph(TREE, { sampleName: 'sample.exe' });
	const info = new RunInfo([{ key: 'monitor', graph }], 'sample.exe');
	info.align('monitor', [], [START, ...times]);
	return info;
}
const outside = { evidence: () => null, activity: () => [] };
const names = (rows: ReturnType<typeof listRows>['rows']) =>
	rows.map((r) => (r.type === 'item' ? r.item.name : r.type === 'more' ? 'more' : r.label));

describe('tableKind', () => {
	it('goes by topic and columns', () => {
		const files = tableBlock([{ path: 'a', time: 'b' }]);
		expect(tableKind('filesystem', files)).toBe('files');
		expect(tableKind('strings', files)).toBeNull();
		expect(tableKind('registry', files)).toBeNull();
		expect(tableKind('detections', tableBlock([{ rule: 'R', score: 1 }]))).toBe('detections');
		expect(tableKind('detections', tableBlock([{ rule: 'R', pattern: '$a', count: 1 }]))).toBe(
			'patterns'
		);
		expect(tableKind('detections', tableBlock([{ rule: 'R' }]))).toBeNull();
	});
});

describe('RunInfo', () => {
	it('counts what the sample started as the sample', () => {
		const info = run();
		expect([...info.sample].sort()).toEqual(['10', '11']);
		expect(info.isSample('20')).toBe(false);
		expect(info.seconds('monitor', at(65))).toBe(65);
		expect(info.actor('99', 'C:\\x\\other.exe').name).toBe('other.exe');
	});

	it('counts every process when the sample is unknown', () => {
		expect(new RunInfo([], null).isSample('1')).toBe(true);
	});
});

describe('writtenFiles', () => {
	const row = (path: string, pid: string, seconds: number) => ({ path, pid, time: at(seconds) });
	const files = (rows: ReturnType<typeof row>[]) =>
		writtenFiles([table('filesystem', rows)], run(), [], String)!;

	it('shows one file once, however often it was written', () => {
		const set = files([
			row('C:\\Temp\\a.exe', '10', 3),
			row('C:\\temp\\A.exe', '10', 9),
			row('C:\\Temp\\b.txt', '20', 5)
		]);
		expect(set.items).toHaveLength(2);
		expect(set.others).toBe(true);
		const shown = shownItems(set, listState());
		expect(shown.map((i) => [i.name, i.end])).toEqual([['a.exe', '0:03']]);
		expect(set.count(shown, false)).toBe('1 file');
	});

	it('shortens user folders and keeps the full path to copy', () => {
		const [item] = files([row('C:\\Users\\Ann\\AppData\\Local\\x\\a.dll', '10', 1)]).items;
		expect(item.path[0].label).toBe('%LOCALAPPDATA%');
		expect(item.copy).toContain('C:\\Users\\Ann\\AppData\\Local\\x\\a.dll');
	});

	it('is null without files', () => {
		expect(writtenFiles([], run(), [], String)).toBeNull();
	});
});

describe('registryValues', () => {
	const row = (key: string, pid: string, seconds: number, data = '1') => ({
		key,
		pid,
		data,
		time: at(seconds)
	});

	it('marks autostart values and matched ones', () => {
		const key = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater';
		const tables = [table('registry', [row(key, '10', 2), row('HKCU\\Software\\X\\Y', '10', 3)])];
		const set = registryValues(tables, run(), new Map([['hkcu\\software\\x\\y', 'Some rule']]))!;
		expect(set.items.find((i) => i.name === 'Updater')!.kinds).toContain('autostart');
		expect(set.count(set.items, false)).toBe('2 values');
		const matched = set.items.find((i) => i.name === 'Y')!;
		expect(matched).toMatchObject({ hit: 'Some rule', tone: 'hit' });
		expect(set.details(matched).hit).toEqual({ rule: 'Some rule' });
	});

	it('names Windows networking as the cause of RAS tracing', () => {
		const key = 'HKLM\\Software\\Microsoft\\Tracing\\a_RASAPI32\\FileTracingMask';
		const set = registryValues([table('registry', [row(key, '10', 2)])], run(), new Map())!;
		expect(set.items[0].cause).toBe('Windows networking');
	});
});

describe('destinations', () => {
	it('keeps to the sample until asked for every process', () => {
		const row = (destination: string, pid: string) => ({
			kind: 'dns',
			destination,
			pid,
			first_seen: at(4),
			count: 1
		});
		const set = destinations(
			[table('network', [row('a.example.net', '10'), row('b.example.net', '20')])],
			run()
		)!;
		expect(shownItems(set, listState({ view: 'list' })).map((i) => i.name)).toEqual([
			'a.example.net'
		]);
		expect(shownItems(set, listState({ view: 'list', scope: 'all' }))).toHaveLength(2);
	});

	it('keeps a host the sample looked up when an injected process connects to it', () => {
		const event = (kind: string, destination: string, pid: string, seconds: number) => ({
			kind,
			destination,
			port: kind === 'dns' ? null : 443,
			pid,
			first_seen: at(seconds)
		});
		const rows = [
			event('dns', 'c2.example.net', '10', 4),
			event('tcp', '203.0.113.42', '20', 5),
			event('tcp', '198.51.100.9', '20', 60)
		];
		const set = destinations([table('network', rows)], run())!;
		expect(shownItems(set, listState({ view: 'list' })).map((i) => i.name)).toEqual([
			'c2.example.net'
		]);
	});
});

describe('detections', () => {
	it('keeps the level the engine gave and invents none', () => {
		expect(level('high', null)).toMatchObject({ label: 'High', tone: 'hit' });
		expect(level(null, 80)).toMatchObject({ label: '', tone: 'hit' });
		expect(level(null, null)).toMatchObject({ label: '', tone: 'quiet' });
	});

	it('hangs run-time matches under their process', () => {
		const rows = [
			{ rule: 'Low one', level: 'low', pid: '10', first_seen: at(1) },
			{ rule: 'High one', level: 'high', pid: '11', first_seen: at(2) }
		];
		const set = detections([table('detections', rows)], { run: run(), ...outside })!;
		expect(set.views).toEqual(['tree', 'list']);
		expect(set.count(set.items, false)).toBe('2 matches, 1 high');
		expect(names(listRows(set, listState()).rows)).toEqual([
			'sample.exe',
			'Low one',
			'child.exe',
			'High one'
		]);
		expect(names(listRows(set, listState({ view: 'list' })).rows)).toEqual(['High one', 'Low one']);
	});

	it('lists one rule in several processes once', () => {
		const rows = ['10', '11'].map((pid) => ({ rule: 'R', level: 'high', pid }));
		const set = detections([table('detections', rows)], { run: run(), ...outside })!;
		expect(listRows(set, listState({ view: 'list' })).order).toHaveLength(1);
		expect(set.details(set.items[0]).sections[0].label).toBe('Found in 2 places');
	});

	it('shows file matches with their strings', () => {
		const tables = [
			table('detections', [{ rule: 'R', namespace: 'x', score: 80 }]),
			table('detections', [
				{
					rule: 'R',
					pattern: '$a',
					offset: '0x10',
					preview: 'abc',
					encoding: 'utf-16le',
					data_hex: '610062006300'
				},
				{ rule: 'R', pattern: '$a', offset: '0x20', preview: 'abc' }
			])
		];
		const set = detections(tables, { run: run(), ...outside })!;
		expect(set).toMatchObject({ views: ['list'], endLabel: 'Offset' });
		expect(set.items[0]).toMatchObject({ end: '0x10', cells: { level: { head: '80' } } });
		expect(set.details(set.items[0]).sections[0]).toMatchObject({
			type: 'matches',
			matches: [{ id: '$a', count: 2, encoding: 'Wide', offset: 16, bytes: [97, 0, 98, 0, 99, 0] }]
		});
	});
});

describe('staticAddresses', () => {
	const source = (kind: string, value: string, context: string) => ({
		indicator: { kind, value, context } as Indicator,
		report: 'floss',
		by: 'FLOSS',
		strings: 'static-strings'
	});

	it('merges an address found several ways and puts the surest first', () => {
		const url = 'https://panel.example.net/gate';
		const set = staticAddresses([
			source('network.email', 'a@example.net', 'static string at offset 0x40'),
			source('network.url', url, 'decoded string at 0x1000 (routine 0x2000)'),
			source('network.url', url, 'http c2'),
			source('network.url', 'http://ocsp.digicert.com', 'static string at offset 0x50')
		])!;
		expect(set.count(set.items, false)).toBe('2 found, 1 in the configuration');
		expect(names(listRows(set, listState({ view: 'list' })).rows)).toEqual([
			'panel.example.net',
			'a@example.net',
			'Certificates and standards'
		]);
		const plain = set.items.find((i) => i.name === 'a@example.net')!;
		expect(set.details(plain).sections).toContainEqual(
			expect.objectContaining({ type: 'nearby', section: 'static-strings', offset: 0x40 })
		);
	});
});

describe('listRows', () => {
	it('cuts long folders and says how many are left', () => {
		const rows = Array.from({ length: 20 }, (_, i) => ({
			path: `C:\\Data\\f${i}.txt`,
			pid: '10',
			time: at(i)
		}));
		const set = writtenFiles([table('filesystem', rows)], run(), [], String)!;
		const cut = listRows(set, listState());
		const more = cut.rows.find((r) => r.type === 'more')!;
		expect(cut.order).toHaveLength(8);
		expect(more).toMatchObject({ count: 12 });
		const all = listRows(set, listState({ more: { [more.list]: more.next } }));
		expect(all.order).toHaveLength(20);
	});

	it('sorts a list by a column', () => {
		const rows = ['b', 'a', 'c'].map((n, i) => ({ path: `C:\\D\\${n}`, pid: '10', time: at(i) }));
		const set = writtenFiles([table('filesystem', rows)], run(), [], String)!;
		const order = (desc: boolean) =>
			names(listRows(set, listState({ view: 'list', sort: 'name', desc })).rows);
		expect(order(false)).toEqual(['a', 'b', 'c']);
		expect(order(true)).toEqual(['c', 'b', 'a']);
	});
});

describe('nearbyStrings', () => {
	it('takes the closest strings on both sides', () => {
		const rows = [5, 1, 2, 3, 4, 6, 7, 8, 9].map((n) => ({ offset: `0x${n}`, string: `s${n}` }));
		const section = { id: 's', title: 's', blocks: [tableBlock(rows)] } as Section;
		expect(nearbyStrings(section, 5).map((s) => s.text)).toEqual([
			's2',
			's3',
			's4',
			's6',
			's7',
			's8'
		]);
	});
});

describe('tabFindings', () => {
	const files = tableBlock([{ path: 'C:\\Temp\\a.exe', pid: '10', time: at(1) }]);
	const plugin = (sections: Section[]): PluginView =>
		({
			plugin_name: 'monitor',
			synthesized: false,
			artifacts: [],
			report: { schema_version: 1, plugin: { name: 'Monitor' }, sections }
		}) as unknown as PluginView;
	const section = (change: Partial<Section>): Section =>
		({ id: 'files', title: 'Files', topic: 'filesystem', blocks: [files], ...change }) as Section;
	const find = (
		sections: Section[],
		loaded: Parameters<typeof tabFindings>[0]['loaded'] = () => undefined
	) => {
		const views = [plugin(sections)];
		const content = tabContent(views, pluginStages(views, null), 'static');
		const out = tabFindings({
			content,
			loaded,
			sampleName: null,
			addresses: [],
			inside: [],
			kept: [],
			artifactHref: String
		});
		return { content, found: out.get('filesystem')! };
	};

	it('keeps what the component does not show as a section', () => {
		const note = { type: 'markdown' as const, text: 'Truncated.' };
		const { found } = find([section({ blocks: [files, note] })]);
		expect(found.set?.items).toHaveLength(1);
		expect(found.rest.map((s) => s.blocks)).toEqual([[note]]);
	});

	it('leaves unknown tables alone', () => {
		const { found } = find([section({ blocks: [tableBlock([{ name: 'x' }])] })]);
		expect(found.set).toBeNull();
		expect(found.rest).toHaveLength(1);
	});

	it('waits for the full section, and gives way to its error', () => {
		const outline = section({ blocks: [], omitted_blocks: 1 });
		const { content, found } = find([outline]);
		expect(found).toEqual({ set: null, loading: true, rest: [] });
		const view = content.topics[0].sections[0];
		expect(isNeeded('filesystem', view)).toBe(true);
		expect(isNeeded('filesystem', { ...view, collapsed: true })).toBe(false);
		expect(find([outline], () => ({ section: section({}), error: null })).found.set).not.toBeNull();
		const failed = find([outline], () => ({ section: null, error: 'no' })).found;
		expect(failed).toMatchObject({ set: null, loading: false });
		expect(failed.rest).toHaveLength(1);
	});

	it('adds the topics static analysis has no section for', () => {
		const { content } = find([section({})]);
		const addresses = [
			{
				indicator: { kind: 'network.domain', value: 'a.example.net' } as Indicator,
				report: 'floss',
				by: 'FLOSS',
				strings: null
			}
		];
		const topics = withFindingTopics(content, { addresses, inside: [] }).topics.map((t) => t.id);
		expect(topics.sort()).toEqual(['filesystem', 'network']);
		expect(withFindingTopics(content, { addresses: [], inside: [] })).toBe(content);
	});
});
