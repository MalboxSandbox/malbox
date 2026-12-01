import { describe, it, expect } from 'vitest';
import { advanceTrail, trailEntryFor, TRAIL_MAX } from './trail';

const at = (path: string) => trailEntryFor(new URL(`http://x${path}`));

describe('trailEntryFor', () => {
	it('reads searches, samples and indicator pages', () => {
		expect(at('/search?q=cdn')).toMatchObject({
			kind: 'search',
			label: 'cdn',
			href: '/search?q=cdn'
		});
		expect(at('/search?f=verdict:malicious')).toMatchObject({ label: 'Filters' });
		expect(at('/samples/' + 'A'.repeat(64) + '/runs/3')).toMatchObject({
			kind: 'sample',
			label: 'aaaaaaaa…aaaaaa',
			href: '/samples/' + 'a'.repeat(64)
		});
		expect(at('/indicators/network.url/http%3A%2F%2Fa%2Fb')).toMatchObject({
			kind: 'indicator',
			tag: 'url',
			label: 'http://a/b'
		});
	});

	it('ignores other pages and empty searches', () => {
		expect(at('/search')).toBeNull();
		expect(at('/submissions')).toBeNull();
	});
});

describe('advanceTrail', () => {
	const s = at('/search?q=cdn')!;
	const a = at('/samples/' + 'a'.repeat(64))!;
	const d = at('/indicators/network.domain/x.net')!;

	it('starts at a search and appends pivots', () => {
		expect(advanceTrail([d], s)).toEqual([s]);
		expect(advanceTrail([s, a], d)).toEqual([s, a, d]);
	});

	it('cuts back when revisiting a step', () => {
		expect(advanceTrail([s, a, d], a)).toEqual([s, a]);
	});

	it('clears when leaving pivot pages and stays bounded', () => {
		expect(advanceTrail([s, a], null)).toEqual([]);
		let t = [s];
		for (let i = 0; i < 10; i++) t = advanceTrail(t, at(`/indicators/network.domain/${i}.net`));
		expect(t).toHaveLength(TRAIL_MAX);
	});
});
