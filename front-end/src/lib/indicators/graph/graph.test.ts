import { describe, expect, it } from 'vitest';
import type { ResultHit, SampleHit } from '#lib/api/types.ts';
import {
	glyphOf,
	indicatorRelation,
	isCommon,
	parentDomain,
	sampleRelation,
	tagOf
} from './catalog.ts';
import { countText, fan, place } from './layout.ts';
import {
	collapse,
	indicatorGraph,
	indicatorId,
	mergeGroups,
	sampleGraph,
	sampleGroups,
	sampleId,
	type GraphNode
} from './model.ts';

function sample(sha: string, extra: Partial<SampleHit> = {}): SampleHit {
	return {
		id: 1,
		sha256: sha,
		sha1: '',
		md5: '',
		sha512: '',
		ssdeep: '',
		size: 1024,
		magic: 'PE32 executable (GUI)',
		type: 'executable/windows/pe32',
		created: '2026-12-20T10:00:00Z',
		verdict: null,
		score: null,
		task_count: 1,
		indicator_count: 3,
		plugins: [],
		...extra
	};
}

function finding(
	sha: string,
	source: 'static' | 'dynamic',
	extra: Partial<ResultHit> = {}
): ResultHit {
	return {
		id: Math.floor(Math.random() * 1e6),
		task_id: 8,
		artifact_id: 1,
		sha256: sha,
		type: 'executable/windows/pe32',
		plugin: source === 'dynamic' ? 'network-monitor' : 'strings',
		plugin_version: '1.0.0',
		verdict: null,
		score: null,
		confidence: null,
		labels: [],
		summary: source === 'dynamic' ? 'DNS query, then HTTPS' : 'Name in .rdata',
		ttps: [],
		source,
		created: '2026-12-20T10:00:00Z',
		indicator_count: 1,
		indicators: [],
		...extra
	};
}

describe('relation catalogue', () => {
	it('names the samples of an indicator by how they reported it', () => {
		expect(sampleRelation('network.domain', 'dynamic')).toBe('contacted_by');
		expect(sampleRelation('network.domain', 'static')).toBe('embedded_in');
		expect(sampleRelation('network.url', 'dynamic')).toBe('requested_by');
		expect(sampleRelation('host.mutex', 'dynamic')).toBe('made_by');
		expect(sampleRelation('file.pe.imphash', 'static')).toBe('samples_with_it');
		expect(sampleRelation('network.domain', null)).toBe('reported_in');
	});

	it('places a sample’s indicators by kind and stage', () => {
		expect(indicatorRelation('network.domain', 'dynamic')).toBe('contacted_domains');
		expect(indicatorRelation('network.ipv4', 'static')).toBe('embedded');
		expect(indicatorRelation('file.cert.subject', 'static')).toBe('signed_by');
		expect(indicatorRelation('host.registry_key', 'dynamic')).toBe('host_traces');
		expect(indicatorRelation('hash.sha256', 'dynamic')).toBe('files_written');
		expect(indicatorRelation('attribution.family', 'static')).toBe('family');
	});

	it('knows common infrastructure, and nothing else', () => {
		expect(isCommon('network.domain', 'ctldl.windowsupdate.com')).toBe(true);
		expect(isCommon('network.domain', 'ocsp.digicert.com')).toBe(true);
		expect(isCommon('network.ipv4', '8.8.8.8')).toBe(true);
		expect(isCommon('network.ipv4', '192.168.56.1')).toBe(true);
		expect(isCommon('network.url', 'http://crl.microsoft.com/pki/x.crl')).toBe(true);
		expect(isCommon('network.domain', 'notmicrosoft.com')).toBe(false);
		expect(isCommon('network.domain', 'cdn-update.net')).toBe(false);
		expect(isCommon('network.ipv4', '185.220.101.4')).toBe(false);
	});

	it('finds the parent of a domain, stopping at the registered name', () => {
		expect(parentDomain('dl.cdn-update.net')).toBe('cdn-update.net');
		expect(parentDomain('cdn-update.net')).toBeNull();
		expect(parentDomain('shop.example.co.uk')).toBe('example.co.uk');
		expect(parentDomain('example.co.uk')).toBeNull();
		expect(parentDomain('a.shop.example.co.uk')).toBe('shop.example.co.uk');
	});

	it('gives each kind a glyph and a short tag', () => {
		expect(glyphOf('network.ipv4')).toBe('server');
		expect(glyphOf('network.url')).toBe('link');
		expect(glyphOf('host.mutex')).toBe('slabs');
		expect(glyphOf('file.cert.subject')).toBe('pyramid');
		expect(tagOf('network.domain')).toBe('Domain');
		expect(tagOf('hash.sha256')).toBe('SHA256');
		expect(tagOf('host.mutex')).toBe('Mutex');
	});
});

describe('indicator graph', () => {
	const A = 'a'.repeat(64);
	const B = 'b'.repeat(64);
	const C = 'c'.repeat(64);
	const input = {
		kind: 'network.domain',
		value: 'dl.cdn-update.net',
		verdict: 'malicious' as const,
		score: 90,
		samples: [
			sample(A, { verdict: 'malicious', score: 92 }),
			sample(B, { verdict: 'suspicious', score: 48 }),
			sample(C)
		],
		sampleTotal: 3,
		findings: [
			finding(A, 'dynamic'),
			finding(A, 'dynamic'),
			finding(A, 'static'),
			finding(A, 'dynamic', { task_id: 9 }),
			finding(B, 'static')
		],
		names: new Map([[A, 'invoice_2026_05.exe']]),
		seenWith: [
			{
				title: 'Network',
				items: [
					{ kind: 'network.ipv4', value: '185.220.101.4', count: 2 },
					{ kind: 'network.domain', value: 'x.dl.cdn-update.net', count: 1 },
					{ kind: 'network.domain', value: 'ocsp.digicert.com', count: 3 },
					{ kind: 'detection.yara_rule', value: 'CobaltStrike', count: 2 }
				]
			}
		],
		unit: 'sample' as const,
		related: [
			{
				kind: 'network.ipv4',
				value: '45.9.148.3',
				context: 'resolution',
				connector: 'riskiq',
				indicator_id: null
			}
		]
	};
	const g = indicatorGraph(input);
	const byLabel = (label: string) => g.groups.find((x) => x.label === label)!;

	it('groups samples by how they reported it, strongest stage first', () => {
		expect(byLabel('Contacted by').members.map((m) => m.id)).toEqual([sampleId(A)]);
		expect(byLabel('Embedded in').members.map((m) => m.id)).toEqual([sampleId(B)]);
		expect(byLabel('Reported in').members.map((m) => m.id)).toEqual([sampleId(C)]);
	});

	it('keeps the evidence of a link by type, with repeats counted', () => {
		const m = byLabel('Contacted by').members[0];
		expect(m.runs).toBe(2);
		expect(m.evidence.map((e) => [e.type, e.n])).toEqual([
			['Run', 3],
			['Static', 1]
		]);
		expect(m.evidence[0].items).toEqual([
			expect.objectContaining({ value: 'DNS query, then HTTPS', count: 3 })
		]);
	});

	it('adds the parent, subdomains, connectors and what came along, folding the common', () => {
		expect(byLabel('Parent').members.map((m) => m.id)).toEqual([
			indicatorId('network.domain', 'cdn-update.net')
		]);
		expect(byLabel('Subdomains').members).toHaveLength(1);
		expect(byLabel('Resolution').source).toBe('connector');
		expect(byLabel('Seen with').members.map((m) => g.nodes.get(m.id)!.label)).toEqual([
			'185.220.101.4'
		]);
		expect(byLabel('Common infrastructure').members[0].quiet).toBe(true);
		// Rules are not things.
		expect([...g.nodes.values()].some((n) => n.kind === 'detection.yara_rule')).toBe(false);
	});

	it('draws each thing once', () => {
		const ids = g.groups.flatMap((x) => x.members.map((m) => m.id));
		expect(new Set(ids).size).toBe(ids.length);
	});

	it('merges an expansion without drawing a thing twice, and collapses it again', () => {
		const ip = indicatorId('network.ipv4', '185.220.101.4');
		const nodes = new Map<string, GraphNode>(g.nodes);
		const found = sampleGroups(
			ip,
			'network.ipv4',
			[sample(A), sample('d'.repeat(64))],
			[finding(A, 'dynamic'), finding('d'.repeat(64), 'dynamic')],
			new Map(),
			nodes
		);
		const merged = mergeGroups(g, found, nodes);
		const added = merged.groups.filter((x) => x.parent === ip);
		expect(added).toHaveLength(1);
		expect(added[0].total).toBe(2);
		expect(added[0].members.map((m) => m.id)).toEqual([sampleId('d'.repeat(64))]);
		expect(collapse(merged, ip).groups).toHaveLength(g.groups.length);
	});
});

describe('sample graph', () => {
	it('places each indicator once, by its strongest report', () => {
		const g = sampleGraph({
			sha256: 'e'.repeat(64),
			name: 'invoice.exe',
			type: null,
			magic: 'PE32 executable',
			size: 1_200_000,
			verdict: 'malicious',
			score: 92,
			indicators: [
				{ kind: 'network.domain', value: 'cdn-update.net', stage: 'static', context: 'string' },
				{ kind: 'network.domain', value: 'cdn-update.net', stage: 'dynamic', context: 'DNS query' },
				{ kind: 'network.domain', value: 'time.windows.com', stage: 'dynamic' },
				{ kind: 'detection.yara_rule', value: 'Beacon', stage: 'static' }
			]
		});
		expect(g.groups.map((x) => [x.label, x.members.length])).toEqual([
			['Contacted domains', 1],
			['Common infrastructure', 1]
		]);
		const m = g.groups[0].members[0];
		expect(m.evidence.map((e) => e.type)).toEqual(['Run', 'Static']);
		expect(g.nodes.get(g.centre)!.sub).toBe('PE32 executable · 1.1 MB');
	});
});

describe('layout', () => {
	it('fans members on arcs at the given spacing', () => {
		const ps = [...fan({ x: 0, y: 0 }, 0, ['a', 'b', 'c'], 60).values()];
		expect(ps).toHaveLength(3);
		for (const p of ps) expect(Math.round(Math.hypot(p.x, p.y))).toBe(60);
	});

	it('says how many are drawn of how many', () => {
		expect(countText(3, 3)).toBe('3');
		expect(countText(3, 4120)).toBe('3 of 4,120');
	});

	it('places every visible group and member without pills overlapping', () => {
		const g = indicatorGraph({
			kind: 'network.domain',
			value: 'a.example.net',
			verdict: null,
			score: null,
			samples: Array.from({ length: 9 }, (_, i) => sample(String(i).repeat(64))),
			sampleTotal: 9,
			findings: Array.from({ length: 9 }, (_, i) =>
				finding(String(i).repeat(64), i % 3 ? 'dynamic' : 'static')
			),
			names: new Map(),
			seenWith: [
				{
					title: 'Network',
					items: Array.from({ length: 6 }, (_, i) => ({
						kind: 'network.ipv4',
						value: `203.0.113.${i}`,
						count: 1
					}))
				}
			],
			unit: 'sample',
			related: []
		});
		const p = place(g, g.groups, (x) => x.members.map((m) => m.id));
		expect(p.pills.size).toBe(g.groups.length);
		expect(p.nodes.size).toBe(1 + g.groups.reduce((n, x) => n + x.members.length, 0));
		const pills = [...p.pills.values()];
		for (let i = 0; i < pills.length; i++)
			for (let j = i + 1; j < pills.length; j++) {
				const [a, b] = [pills[i], pills[j]];
				const apart = Math.abs(a.x - b.x) >= (a.w + b.w) / 2 || Math.abs(a.y - b.y) >= 24;
				expect(apart).toBe(true);
			}
	});
});
