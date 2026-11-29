import { describe, it, expect } from 'vitest';
import { appendClause, clause, relatedSamplesHref } from './query';

describe('search query helpers', () => {
	it('quotes and escapes clause values', () => {
		expect(clause('network.domain', 'a"b')).toBe('network.domain:"a\\"b"');
	});

	it('appends clauses with AND', () => {
		expect(appendClause('', 'x:"1"')).toBe('x:"1"');
		expect(appendClause('a', 'b:"c"')).toBe('a AND b:"c"');
	});

	it('builds related-samples links', () => {
		expect(relatedSamplesHref('hash.sha256', 'ab')).toBe(
			'/search?index=samples&q=hash.sha256%3A%22ab%22'
		);
	});
});
