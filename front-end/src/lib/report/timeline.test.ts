import { describe, expect, it } from 'vitest';
import type { TimelineEvent } from '#lib/api/types.ts';
import {
	activity,
	duration,
	offset,
	parseTimeline,
	summary,
	timelineRows,
	timeTicks,
	toSeconds
} from './timeline.ts';

const SAMPLE = 'C:\\malbox\\samples\\b5b8.bin.exe';
const at = (s: number) => new Date(Date.UTC(2026, 11, 22, 17, 35, 33) + s * 1000).toISOString();
const by = (pid: number, image = SAMPLE) => ({ image, pid });

const EVENTS: TimelineEvent[] = [
	{ ts: at(0), label: `Process started: ${SAMPLE} (PID 6308)`, meta: by(6308) },
	{
		ts: at(3.157),
		label:
			'File created C:\\Users\\John\\AppData\\Local\\Microsoft\\Windows\\INetCache\\01f7\\n\\BraticHvncCore.dll',
		meta: by(6308)
	},
	...['ProxyBypass', 'IntranetName', 'UNCAsIntranet', 'ProxyBypass'].map((v, i) => ({
		ts: at(4.75 + i * 0.004),
		label: `Registry value set HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap\\${v}`,
		meta: by(6308)
	})),
	{ ts: at(9.36), label: 'DNS query nullezz.com', meta: by(6308) },
	{ ts: at(9.407), label: 'DNS query nullezz.com', meta: by(6308) },
	{
		ts: at(18.01),
		label: 'Process started: C:\\Windows\\System32\\svchost.exe (PID 6160)',
		meta: by(6160, 'C:\\Windows\\System32\\svchost.exe')
	}
];

describe('toSeconds', () => {
	it('reads offsets and dates', () => {
		expect(toSeconds(['T+1.5s', '+3s', '12'])).toEqual([1.5, 3, 12]);
		expect(toSeconds(['2026-01-01T00:00:02Z', '2026-01-01T00:00:00Z'])).toEqual([2, 0]);
	});
});

describe('parseTimeline', () => {
	const items = parseTimeline(EVENTS);

	it('reads kind, object and process from the label and meta', () => {
		expect(items.map((i) => i.kind)).toEqual([
			'process',
			'file',
			'registry',
			'registry',
			'registry',
			'registry',
			'dns',
			'dns',
			'process'
		]);
		expect(items[1]).toMatchObject({
			name: 'BraticHvncCore.dll',
			place: 'C:\\…\\INetCache\\01f7\\n',
			pid: '6308'
		});
		expect(items[2]).toMatchObject({
			name: 'ProxyBypass',
			parent: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap'
		});
		expect(items[8]).toMatchObject({ name: 'svchost.exe', pid: '6160' });
	});

	it('takes the first process to start for the sample, unless told', () => {
		expect(items.map((i) => i.sample)).toEqual([
			true,
			true,
			true,
			true,
			true,
			true,
			true,
			true,
			false
		]);
		expect(parseTimeline(EVENTS, new Set(['6160'])).filter((i) => i.sample)).toHaveLength(1);
	});

	it('reads a quoted command line and a step word', () => {
		const [p, s] = parseTimeline([
			{ ts: '0', label: 'Process started: "C:\\a b\\x.exe" -k netsvcs (PID 9)' },
			{ ts: '1', label: 'sample.created: pid 6308 announced to 2 plugins' }
		]);
		expect(p).toMatchObject({ kind: 'process', name: 'x.exe', place: '-k netsvcs', pid: '9' });
		expect(s).toMatchObject({
			kind: 'step',
			tag: 'Sample created',
			name: 'pid 6308 announced to 2 plugins'
		});
	});

	it('keeps severity, technique and the rest of meta', () => {
		const [e] = parseTimeline([
			{
				ts: 'T+4.2s',
				label: 'Process hollowing',
				severity: 'High',
				meta: { technique: 'T1055.012', apis: ['A', 'B'], target_pid: 4812 }
			}
		]);
		expect(e).toMatchObject({
			severity: 'high',
			technique: 'T1055.012',
			apis: ['A', 'B'],
			extra: [['target_pid', '4812']]
		});
	});
});

describe('timelineRows', () => {
	const items = parseTimeline(EVENTS);

	it('folds a burst, stacks repeats and marks a quiet stretch', () => {
		const rows = timelineRows(items, { open: {}, limit: 60 });
		expect(rows.map((r) => r.type)).toEqual(['event', 'event', 'burst', 'event', 'quiet', 'event']);
		const burst = rows[2];
		expect(burst).toMatchObject({
			name: 'ZoneMap',
			names: 'ProxyBypass, IntranetName, UNCAsIntranet',
			count: 4
		});
		expect(rows[3]).toMatchObject({ type: 'event', count: 2 });
		expect(rows[4]).toMatchObject({ type: 'quiet' });
	});

	it('opens a burst and caps the list', () => {
		const open = timelineRows(items, { open: { b2: true }, limit: 60 });
		expect(open.filter((r) => r.type === 'event' && r.inside)).toHaveLength(4);
		const capped = timelineRows(items, { open: {}, limit: 2 });
		expect(capped.at(-1)).toEqual({ type: 'more', id: 'more', count: 3 });
	});
});

describe('strip and text', () => {
	const items = parseTimeline(EVENTS);

	it('counts the sample apart in each slice', () => {
		const slices = activity(items, 18.01, 4);
		expect(slices.map((s) => [s.sample, s.other])).toEqual([
			[2, 0],
			[4, 0],
			[2, 0],
			[0, 1]
		]);
	});

	it('writes times and lengths', () => {
		expect(offset(4.75)).toBe('0:04.8');
		expect(offset(4.75, 3)).toBe('0:04.750');
		expect(offset(3725, 0)).toBe('1:02:05');
		expect(duration(0.016)).toBe('16 ms');
		expect(duration(210)).toBe('3 min 30 s');
		expect(summary(EVENTS)).toBe('9 events, 18 s');
		expect(
			summary([
				{ ts: 'T+0s', label: 'ready: x' },
				{ ts: 'T+300s', label: 'stop: timeout' }
			])
		).toBe('2 steps, 5 min');
		expect(timeTicks(210).map((t) => t.label)).toEqual([
			'0:00',
			'0:30',
			'1:00',
			'1:30',
			'2:00',
			'2:30',
			'3:00',
			'3:30'
		]);
	});
});
