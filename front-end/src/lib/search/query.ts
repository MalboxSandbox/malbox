/** Quote a value for the search query language, escaping `\` and `"`. */
export function quoteValue(v: string): string {
	return `"${v.replace(/[\\"]/g, (c) => `\\${c}`)}"`;
}

/** A `field:"value"` clause. */
export function clause(field: string, value: string): string {
	return `${field}:${quoteValue(value)}`;
}

/** AND a clause onto an existing query. */
export function appendClause(q: string, c: string): string {
	const trimmed = q.trim();
	return trimmed ? `${trimmed} AND ${c}` : c;
}

/** Link to the samples search for every sample sharing this indicator. */
export function relatedSamplesHref(kind: string, value: string): string {
	return `/search?index=samples&q=${encodeURIComponent(clause(kind, value))}`;
}
