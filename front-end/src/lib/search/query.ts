import { INDICATOR_KINDS } from '#lib/indicators/kinds.ts';
import type { SearchIndex } from '#lib/api/types.ts';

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

/** One refinement picked from the filter rail: `field` equals `value`. */
export interface Filter {
	field: string;
	value: string;
}

/** Reads `f=field:value` filters from a URL query, dropping malformed ones. */
export function parseFilters(params: URLSearchParams): Filter[] {
	const out: Filter[] = [];
	for (const raw of params.getAll('f')) {
		const i = raw.indexOf(':');
		if (i <= 0 || i === raw.length - 1) continue;
		const f = { field: raw.slice(0, i), value: raw.slice(i + 1) };
		if (!out.some((o) => o.field === f.field && o.value === f.value)) out.push(f);
	}
	return out;
}

/** Filters grouped by field, in first-seen order. */
export function groupFilters(filters: Filter[]): { field: string; values: string[] }[] {
	const groups: { field: string; values: string[] }[] = [];
	for (const f of filters) {
		const g = groups.find((x) => x.field === f.field);
		if (g) g.values.push(f.value);
		else groups.push({ field: f.field, values: [f.value] });
	}
	return groups;
}

// A range value such as `>=80` or `>now-7d`, sent unquoted.
const COMPARISON = /^(>=|<=|>|<)[^\s"()]+$/;

/** Whether a filter is a range (`score:>=80`) rather than an exact value. */
export function isComparison(f: Filter): boolean {
	return COMPARISON.test(f.value);
}

/** The clause for one filter: ranges unquoted, exact values quoted. */
export function filterClause(f: Filter): string {
	return isComparison(f) ? `${f.field}:${f.value}` : clause(f.field, f.value);
}

/**
 * The query sent for one index: the typed text AND every filter. Exact values
 * of one field are ORed; ranges are ANDed (`score:>=50 AND score:<=80`).
 * Filters on fields the index lacks are left out, so the same refinements can
 * be applied to every result tab.
 */
export function buildQuery(text: string, filters: Filter[], fields?: ReadonlySet<string>): string {
	const parts: string[] = [];
	const kept = filters.filter((f) => !fields || fields.has(f.field));
	const groups = groupFilters(kept.filter((f) => !isComparison(f)));
	const ranges = kept.filter(isComparison);
	const t = text.trim();
	if (t) parts.push(groups.length + ranges.length > 0 ? `(${t})` : t);
	for (const g of groups) {
		const clauses = g.values.map((v) => clause(g.field, v));
		parts.push(clauses.length > 1 ? `(${clauses.join(' OR ')})` : clauses[0]);
	}
	for (const r of ranges) parts.push(filterClause(r));
	return parts.join(' AND ');
}

/** Link to the search page. Samples is the default tab and is left out. */
export function searchHref(p: { q?: string; index?: SearchIndex; filters?: Filter[] }): string {
	const params = new URLSearchParams();
	if (p.q?.trim()) params.set('q', p.q.trim());
	if (p.index && p.index !== 'samples') params.set('index', p.index);
	for (const f of p.filters ?? []) params.append('f', `${f.field}:${f.value}`);
	const qs = params.toString();
	return qs ? `/search?${qs}` : '/search';
}

/** Link to the samples search for every sample sharing this indicator. */
export function relatedSamplesHref(kind: string, value: string): string {
	return searchHref({ q: clause(kind, value) });
}

/** Link to an indicator's own page. */
export function indicatorHref(kind: string, value: string): string {
	return `/indicators/${encodeURIComponent(kind)}/${encodeURIComponent(value)}`;
}

export type HashType = 'md5' | 'sha1' | 'sha256' | 'sha512';

const HASH_LENGTHS: Record<number, HashType> = {
	32: 'md5',
	40: 'sha1',
	64: 'sha256',
	128: 'sha512'
};

/** The hash type of a bare hex digest, or null. */
export function detectHash(text: string): HashType | null {
	const t = text.trim();
	if (!/^[0-9a-fA-F]+$/.test(t)) return null;
	return HASH_LENGTHS[t.length] ?? null;
}

// File extensions that look like TLDs in a bare `name.ext` and should not be
// read as domains.
const FILE_EXTENSIONS = new Set([
	'exe',
	'dll',
	'sys',
	'scr',
	'msi',
	'lnk',
	'bat',
	'cmd',
	'ps1',
	'vbs',
	'js',
	'jar',
	'hta',
	'doc',
	'docx',
	'docm',
	'xls',
	'xlsx',
	'xlsm',
	'ppt',
	'pptx',
	'pdf',
	'rtf',
	'txt',
	'html',
	'zip',
	'rar',
	'7z',
	'iso',
	'img',
	'gz',
	'tar',
	'bin',
	'elf',
	'apk',
	'dmg',
	'py',
	'sh'
]);

const KIND_SET: ReadonlySet<string> = new Set(INDICATOR_KINDS);

/**
 * The indicator a search text names, if it names exactly one: a typed
 * `kind:"value"` clause, a hash, an IPv4 address, a URL or a domain.
 */
export function detectIndicator(text: string): { kind: string; value: string } | null {
	const t = text.trim();
	if (!t) return null;
	const typed = t.match(/^([a-z][a-z0-9_.]*):(?:"((?:[^"\\]|\\.)*)"|(\S+))$/);
	if (typed && KIND_SET.has(typed[1])) {
		const value = typed[2] !== undefined ? typed[2].replace(/\\(.)/g, '$1') : typed[3];
		return value ? { kind: typed[1], value } : null;
	}
	if (/\s/.test(t)) return null;
	const hash = detectHash(t);
	if (hash) return { kind: `hash.${hash}`, value: t.toLowerCase() };
	if (/^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/.test(t)) {
		return { kind: 'network.ipv4', value: t };
	}
	if (/^https?:\/\/\S+$/i.test(t)) return { kind: 'network.url', value: t };
	const domain = t.toLowerCase().match(/^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+([a-z]{2,24})$/);
	if (domain && !FILE_EXTENSIONS.has(domain[1]))
		return { kind: 'network.domain', value: t.toLowerCase() };
	return null;
}

/**
 * The query matching an indicator in one index. A file hash also matches the
 * sample itself (its own hash fields), so pivoting on a sample's hash shows
 * the sample and what it produced. Given the index's searchable `fields`,
 * clauses on other fields are left out (empty when none is left).
 */
export function indicatorQuery(
	kind: string,
	value: string,
	index: SearchIndex,
	fields?: ReadonlySet<string>
): string {
	const own = kind.startsWith('hash.') ? kind.slice(5) : '';
	const ownFields = index === 'samples' ? ['md5', 'sha1', 'sha256', 'sha512'] : ['sha256'];
	return [ownFields.includes(own) ? own : '', kind]
		.filter((f) => f && (!fields || fields.has(f)))
		.map((f) => clause(f, value))
		.join(' OR ');
}

/** A plugin's own kind: `custom.<name>`, dotted segments of `[a-z0-9_]`. */
const CUSTOM_KIND = /^custom\.[a-z0-9_]+(\.[a-z0-9_]+)*$/;

/** Whether a kind has an indicator page: an ontology kind, a custom kind or an ATT&CK technique. */
export function isPivotKind(kind: string): boolean {
	return kind === 'ttp' || KIND_SET.has(kind) || CUSTOM_KIND.test(kind);
}

/**
 * The query to count one filter group's values with: everything except that
 * group's own picks. Picking `type:text/plain` then still lists every other
 * type with its count, while the other filters keep narrowing the counts.
 */
export function facetQuery(
	text: string,
	filters: Filter[],
	field: string,
	fields?: ReadonlySet<string>
): string {
	const others = filters.filter((f) => f.field !== field || isComparison(f));
	return buildQuery(text, others, fields) || '*';
}

/**
 * Facet requests for `facetFields`: fields counted with the same query share a
 * request, at most `perRequest` fields each (the API takes 5).
 */
export function facetRequests(
	text: string,
	filters: Filter[],
	facetFields: string[],
	fields?: ReadonlySet<string>,
	perRequest = 5
): { q: string; fields: string[] }[] {
	const byQuery = new Map<string, string[]>();
	for (const field of facetFields) {
		const q = facetQuery(text, filters, field, fields);
		byQuery.set(q, [...(byQuery.get(q) ?? []), field]);
	}
	const out: { q: string; fields: string[] }[] = [];
	for (const [q, group] of byQuery) {
		for (let i = 0; i < group.length; i += perRequest) {
			out.push({ q, fields: group.slice(i, i + perRequest) });
		}
	}
	return out;
}
