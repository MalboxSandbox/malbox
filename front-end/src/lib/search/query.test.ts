import { describe, it, expect } from 'vitest';
import {
	appendClause,
	buildQuery,
	clause,
	isPivotKind,
	detectHash,
	detectIndicator,
	facetQuery,
	facetRequests,
	indicatorHref,
	indicatorQuery,
	parseFilters,
	relatedSamplesHref,
	searchHref
} from './query';

describe('search query helpers', () => {
	it('quotes and escapes clause values', () => {
		expect(clause('network.domain', 'a"b')).toBe('network.domain:"a\\"b"');
	});

	it('appends clauses with AND', () => {
		expect(appendClause('', 'x:"1"')).toBe('x:"1"');
		expect(appendClause('a', 'b:"c"')).toBe('a AND b:"c"');
	});

	it('builds related-samples links', () => {
		expect(relatedSamplesHref('hash.sha256', 'ab')).toBe('/search?q=hash.sha256%3A%22ab%22');
	});

	it('builds indicator links', () => {
		expect(indicatorHref('network.url', 'http://a/b?c')).toBe(
			'/indicators/network.url/http%3A%2F%2Fa%2Fb%3Fc'
		);
	});
});

describe('filters', () => {
	it('parses f params and drops malformed or repeated ones', () => {
		const p = new URLSearchParams(
			'f=verdict:malicious&f=bad&f=:x&f=type:executable/pe32&f=verdict:malicious&f=x:'
		);
		expect(parseFilters(p)).toEqual([
			{ field: 'verdict', value: 'malicious' },
			{ field: 'type', value: 'executable/pe32' }
		]);
	});

	it('keeps colons inside values', () => {
		expect(parseFilters(new URLSearchParams('f=network.url:http://a'))).toEqual([
			{ field: 'network.url', value: 'http://a' }
		]);
	});

	it('round-trips through searchHref', () => {
		const href = searchHref({
			q: ' cdn ',
			index: 'tasks',
			filters: [{ field: 'verdict', value: 'malicious' }]
		});
		expect(href).toBe('/search?q=cdn&index=tasks&f=verdict%3Amalicious');
		expect(searchHref({ index: 'samples' })).toBe('/search');
	});
});

describe('buildQuery', () => {
	const f = [
		{ field: 'verdict', value: 'malicious' },
		{ field: 'type', value: 'executable/pe32' },
		{ field: 'verdict', value: 'suspicious' }
	];

	it('ORs values of one field and ANDs groups with the text', () => {
		expect(buildQuery('cdn OR x', f)).toBe(
			'(cdn OR x) AND (verdict:"malicious" OR verdict:"suspicious") AND type:"executable/pe32"'
		);
	});

	it('leaves the text bare without filters', () => {
		expect(buildQuery(' cdn ', [])).toBe('cdn');
		expect(buildQuery('', [])).toBe('');
	});

	it('skips filters on fields the index lacks', () => {
		expect(buildQuery('', f, new Set(['verdict', 'status']))).toBe(
			'(verdict:"malicious" OR verdict:"suspicious")'
		);
	});
});

describe('range filters', () => {
	it('keeps ranges unquoted and ANDs them', () => {
		expect(
			buildQuery('', [
				{ field: 'score', value: '>=50' },
				{ field: 'score', value: '<=80' },
				{ field: 'created', value: '>now-7d' },
				{ field: 'verdict', value: 'malicious' }
			])
		).toBe('verdict:"malicious" AND score:>=50 AND score:<=80 AND created:>now-7d');
	});

	it('quotes values that only look like ranges', () => {
		expect(buildQuery('', [{ field: 'label', value: '>bad value' }])).toBe('label:">bad value"');
	});
});

describe('facet counts', () => {
	const filters = [
		{ field: 'type', value: 'text/plain' },
		{ field: 'verdict', value: 'malicious' },
		{ field: 'score', value: '>=50' }
	];

	it('counts a group without its own picks but with every other filter', () => {
		expect(facetQuery('cdn', filters, 'type')).toBe('(cdn) AND verdict:"malicious" AND score:>=50');
		expect(facetQuery('cdn', filters, 'plugin')).toBe(
			'(cdn) AND type:"text/plain" AND verdict:"malicious" AND score:>=50'
		);
		expect(facetQuery('', [{ field: 'type', value: 'x' }], 'type')).toBe('*');
	});

	it('shares a request between groups counted the same way', () => {
		const reqs = facetRequests('', filters, ['verdict', 'type', 'plugin', 'source']);
		expect(reqs).toEqual([
			{ q: 'type:"text/plain" AND score:>=50', fields: ['verdict'] },
			{ q: 'verdict:"malicious" AND score:>=50', fields: ['type'] },
			{
				q: 'type:"text/plain" AND verdict:"malicious" AND score:>=50',
				fields: ['plugin', 'source']
			}
		]);
	});

	it('splits large groups to the per-request limit', () => {
		const many = ['a', 'b', 'c', 'd', 'e', 'f', 'g'];
		expect(facetRequests('', [], many).map((r) => r.fields)).toEqual([
			['a', 'b', 'c', 'd', 'e'],
			['f', 'g']
		]);
	});
});

describe('detection', () => {
	it('recognises hash lengths', () => {
		expect(detectHash('a'.repeat(32))).toBe('md5');
		expect(detectHash('A'.repeat(64))).toBe('sha256');
		expect(detectHash('g'.repeat(64))).toBeNull();
		expect(detectHash('a'.repeat(63))).toBeNull();
	});

	it('names the indicator a text points at', () => {
		expect(detectIndicator('cdn-update.net')).toEqual({
			kind: 'network.domain',
			value: 'cdn-update.net'
		});
		expect(detectIndicator('185.220.101.4')).toEqual({
			kind: 'network.ipv4',
			value: '185.220.101.4'
		});
		expect(detectIndicator('http://x.io/gate.php')).toEqual({
			kind: 'network.url',
			value: 'http://x.io/gate.php'
		});
		expect(detectIndicator('host.mutex:"Global\\\\Mx"')).toEqual({
			kind: 'host.mutex',
			value: 'Global\\Mx'
		});
		expect(detectIndicator('B'.repeat(40))).toEqual({ kind: 'hash.sha1', value: 'b'.repeat(40) });
	});

	it('ignores file names, free text and non-indicator fields', () => {
		expect(detectIndicator('invoice.exe')).toBeNull();
		expect(detectIndicator('cobalt strike')).toBeNull();
		expect(detectIndicator('verdict:malicious')).toBeNull();
		expect(detectIndicator('999.1.1.1')).toBeNull();
	});
});

describe('indicatorQuery', () => {
	it('matches a sample by its own hash too', () => {
		expect(indicatorQuery('hash.md5', 'ab', 'samples')).toBe('md5:"ab" OR hash.md5:"ab"');
		expect(indicatorQuery('hash.md5', 'ab', 'results')).toBe('hash.md5:"ab"');
		expect(indicatorQuery('hash.sha256', 'ab', 'results')).toBe('sha256:"ab" OR hash.sha256:"ab"');
		expect(indicatorQuery('network.domain', 'x.net', 'samples')).toBe('network.domain:"x.net"');
		expect(indicatorQuery('ttp', 'T1055', 'results')).toBe('ttp:"T1055"');
		const hashesOnly = new Set(['md5', 'sha1', 'sha256', 'sha512']);
		expect(indicatorQuery('hash.md5', 'ab', 'samples', hashesOnly)).toBe('md5:"ab"');
		expect(indicatorQuery('network.domain', 'x.net', 'samples', hashesOnly)).toBe('');
	});
});

describe('isPivotKind', () => {
	it('accepts ontology, custom and ATT&CK kinds only', () => {
		expect(isPivotKind('file.pe.import')).toBe(true);
		expect(isPivotKind('custom.dotnet.mvid')).toBe(true);
		expect(isPivotKind('ttp')).toBe(true);
		expect(isPivotKind('custom.')).toBe(false);
		expect(isPivotKind('custom.Bad')).toBe(false);
		expect(isPivotKind('file.unknown')).toBe(false);
	});
});
