import { describe, expect, it } from 'vitest';
import { formatCell, isHttpUrl, searchTexts, sortedOrder, visibleRows } from './table';

describe('formatCell', () => {
	it('shows times in UTC with seconds and leaves unparseable ones alone', () => {
		expect(formatCell('2026-12-05T09:34:26+01:00', 'datetime')).toBe('2026-12-05 08:34:26 UTC');
		expect(formatCell('yesterday', 'datetime')).toBe('yesterday');
	});
});

describe('isHttpUrl', () => {
	it('links only a single http(s) URL', () => {
		expect(isHttpUrl('https://attack.mitre.org/techniques/T1059/')).toBe(true);
		expect(isHttpUrl('http://example.com')).toBe(true);
		expect(isHttpUrl('https://a.example, https://b.example')).toBe(false);
		expect(isHttpUrl('javascript:alert(1)')).toBe(false);
		expect(isHttpUrl('see https://a.example')).toBe(false);
		expect(isHttpUrl('ftp://a.example')).toBe(false);
	});
});

describe('sortedOrder', () => {
	it('sorts hex numerically past 2^53, with non-hex values after', () => {
		const rows = [
			{ a: '0xffffffffffffffff' },
			{ a: 'file' },
			{ a: '0x10' },
			{ a: '' },
			{ a: '0xfffffffffffffffe' },
			{ a: '0x9' },
			{ a: null }
		];
		const order = sortedOrder(rows, { key: 'a', label: 'A', type: 'hex' });
		expect(order.map((i) => rows[i].a)).toEqual([
			null,
			'0x9',
			'0x10',
			'0xfffffffffffffffe',
			'0xffffffffffffffff',
			'',
			'file'
		]);
	});

	it('sorts times by instant, not by text', () => {
		const rows = [{ t: '2026-01-01T10:00:00+05:00' }, { t: '2026-01-01T06:00:00Z' }];
		const order = sortedOrder(rows, { key: 't', label: 'T', type: 'datetime' });
		expect(order).toEqual([0, 1]);
	});
});

describe('visibleRows', () => {
	const columns = [
		{ key: 'name', label: 'Name' },
		{ key: 'n', label: 'N', type: 'number' as const }
	];

	it('filters in sort order and leaves an unfiltered table alone', () => {
		const rows = [
			{ name: 'Beta', n: 2 },
			{ name: 'alpha', n: 1 },
			{ name: 'gamma', n: 3 }
		];
		const texts = searchTexts(rows, columns);
		expect(visibleRows(null, () => texts, '')).toBeNull();
		expect(visibleRows([2, 1, 0], () => texts, 'A')).toEqual([2, 1, 0]);
		expect(visibleRows([2, 1, 0], () => texts, 'bet')).toEqual([0]);
		expect(visibleRows(null, () => texts, '  ')).toBeNull();
	});

	it('sorts and searches 250k rows quickly', () => {
		const rows = Array.from({ length: 250_000 }, (_, i) => ({
			name: `proc-${(i * 7919) % 250_000}.exe`,
			n: i
		}));
		const start = performance.now();
		const order = sortedOrder(rows, columns[0]);
		const texts = searchTexts(rows, columns);
		const hits = visibleRows(order, () => texts, 'proc-12345.');
		expect(hits?.map((i) => rows[i].name)).toEqual(['proc-12345.exe']);
		expect(performance.now() - start).toBeLessThan(5000);
	});
});
