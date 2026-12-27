import { describe, it, expect } from 'vitest';
import { relatedIndicators } from './relations';
import type { ResultHit } from '#lib/api/types.ts';

function hit(id: number, sha256: string, indicators: [string, string][], ttps: string[] = []) {
	return {
		id,
		sha256,
		ttps,
		indicators: indicators.map(([kind, value]) => ({ kind, value }))
	} as unknown as ResultHit;
}

describe('relatedIndicators', () => {
	const self = { kind: 'network.domain', value: 'cdn-update.net' };

	it('groups like the report: imports apart from files, techniques with detections', () => {
		const groups = relatedIndicators(
			{
				'network.domain': [
					{ value: 'CDN-update.net', count: 3 },
					{ value: 'api.ipify.org', count: 2 }
				],
				'file.pe.import': [{ value: 'kernel32.dll!LoadLibraryW', count: 3 }],
				'file.name': [{ value: 'a.exe', count: 1 }],
				'detection.av_label': [{ value: 'Win.Bulz', count: 1 }]
			},
			[hit(1, 'a', [], ['T1055'])],
			self,
			'sample'
		);
		expect(groups.map((g) => [g.title, g.items.map((i) => i.value)])).toEqual([
			['Network', ['api.ipify.org']],
			['Files', ['a.exe']],
			['Imports and exports', ['kernel32.dll!LoadLibraryW']],
			['Detections', ['Win.Bulz', 'T1055']]
		]);
	});

	it('counts kinds without facets in the hits, per sample or per finding', () => {
		const hits = [
			hit(
				1,
				'a',
				[
					['custom.mvid', 'm'],
					['network.domain', 'skipped.example']
				],
				['T1055']
			),
			hit(2, 'a', [['custom.mvid', 'm']], ['T1055']),
			hit(3, 'b', [['custom.mvid', 'm']])
		];
		const facets = { 'network.domain': [] };
		const bySample = relatedIndicators(facets, hits, self, 'sample').flatMap((g) => g.items);
		expect(bySample).toEqual([
			{ kind: 'ttp', value: 'T1055', count: 1 },
			{ kind: 'custom.mvid', value: 'm', count: 2 }
		]);
		const byFinding = relatedIndicators(facets, hits, self, 'finding').flatMap((g) => g.items);
		expect(byFinding.map((i) => i.count)).toEqual([2, 3]);
	});

	it('orders by count and caps each group', () => {
		const buckets = Array.from({ length: 12 }, (_, i) => ({ value: `10.0.0.${i}`, count: i }));
		const [network] = relatedIndicators({ 'network.ipv4': buckets }, [], self, 'sample', 5);
		expect(network.items.map((i) => i.count)).toEqual([11, 10, 9, 8, 7]);
	});

	it('takes turns between kinds on equal counts', () => {
		const one = (...values: string[]) => values.map((value) => ({ value, count: 1 }));
		const [network] = relatedIndicators(
			{
				'network.ipv4': one('1.1.1.1', '2.2.2.2', '3.3.3.3'),
				'network.domain': one('a.example', 'b.example'),
				'network.url': [...one('http://u'), { value: 'http://top', count: 2 }]
			},
			[],
			self,
			'sample',
			5
		);
		expect(network.items.map((i) => i.value)).toEqual([
			'http://top',
			'a.example',
			'1.1.1.1',
			'http://u',
			'b.example'
		]);
	});
});
