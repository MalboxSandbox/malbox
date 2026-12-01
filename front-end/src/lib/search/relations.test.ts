import { describe, it, expect } from 'vitest';
import { relatedIndicators } from './relations';
import type { ResultHit } from '#lib/api/types.ts';

function hit(sha256: string, created: string, indicators: [string, string][], ttps: string[] = []) {
	return {
		sha256,
		created,
		ttps,
		indicators: indicators.map(([kind, value]) => ({ kind, value }))
	} as unknown as ResultHit;
}

describe('relatedIndicators', () => {
	const self = { kind: 'network.domain', value: 'cdn-update.net' };

	it('groups co-occurring indicators by topic, counting distinct samples', () => {
		const groups = relatedIndicators(
			[
				hit('a', '2026-11-29T00:00:00Z', [
					['network.domain', 'CDN-update.net'],
					['network.ipv4', '1.2.3.4'],
					['host.mutex', 'M']
				]),
				hit('a', '2026-11-30T00:00:00Z', [['network.ipv4', '1.2.3.4']], ['T1055']),
				hit('b', '2026-11-22T00:00:00Z', [
					['network.ipv4', '1.2.3.4'],
					['network.url', 'http://x'],
					['crypto.wallet', 'w']
				])
			],
			self
		);
		expect(groups.map((g) => g.title)).toEqual(['Network', 'Host', 'Detections', 'Other']);
		expect(groups[0].items[0]).toEqual({
			kind: 'network.ipv4',
			value: '1.2.3.4',
			samples: 2,
			first: '2026-11-22T00:00:00Z'
		});
		expect(groups[0].items.map((i) => i.value)).toEqual(['1.2.3.4', 'http://x']);
		expect(groups[2].items[0]).toMatchObject({ kind: 'ttp', value: 'T1055', samples: 1 });
	});

	it('caps each group', () => {
		const many = hit(
			'a',
			'2026-11-29T00:00:00Z',
			Array.from({ length: 12 }, (_, i) => ['network.ipv4', `10.0.0.${i}`] as [string, string])
		);
		expect(relatedIndicators([many], self, 5)[0].items).toHaveLength(5);
	});
});
