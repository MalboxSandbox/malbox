import type { Column, ColumnType } from '#lib/api/types.ts';

/** Rows a report table shows per page. */
export const PAGE_SIZE = 100;

/** Column types whose long values are cut short with a way to see them whole. */
const TRUNCATED: ReadonlySet<ColumnType | undefined> = new Set([
	undefined,
	'string',
	'mono',
	'hex',
	'link'
]);

export function isTruncated(type: ColumnType | undefined): boolean {
	return TRUNCATED.has(type);
}

/** An ISO 8601 time as `YYYY-MM-DD HH:MM:SS UTC`, or null when it does not parse. */
export function formatUtc(value: string): string | null {
	const d = new Date(value);
	if (Number.isNaN(d.getTime())) return null;
	const iso = d.toISOString();
	return `${iso.slice(0, 10)} ${iso.slice(11, 19)} UTC`;
}

/** The same time in the viewer's zone, for a tooltip; null when it does not parse. */
export function formatLocal(value: string): string | null {
	const d = new Date(value);
	return Number.isNaN(d.getTime()) ? null : d.toLocaleString();
}

/**
 * True when the whole value is one absolute http(s) URL, the only kind a
 * `link` column links; lists of URLs and free text stay plain text.
 */
export function isHttpUrl(value: string): boolean {
	if (/\s/.test(value) || !/^https?:\/\//i.test(value)) return false;
	try {
		const { protocol } = new URL(value);
		return protocol === 'http:' || protocol === 'https:';
	} catch {
		return false;
	}
}

/** A cell's value as text, the way the table shows and copies it. */
export function formatCell(value: unknown, type: ColumnType | undefined): string {
	if (value == null) return '-';
	switch (type) {
		case 'datetime': {
			const s = String(value);
			return formatUtc(s) ?? s;
		}
		case 'number':
			return typeof value === 'number' ? new Intl.NumberFormat().format(value) : String(value);
		case 'bool':
			return value ? '✓' : '✗';
		default:
			return typeof value === 'object' ? JSON.stringify(value) : String(value);
	}
}

type SortKey = null | number | bigint | string;

const HEX = /^0x[0-9a-f]+$/i;

function sortKey(value: unknown, type: ColumnType | undefined): SortKey {
	if (value == null) return null;
	if (typeof value === 'number') return value;
	if (typeof value === 'boolean') return value ? 1 : 0;
	const s = typeof value === 'object' ? JSON.stringify(value) : String(value);
	if (type === 'hex') {
		const t = s.trim();
		if (HEX.test(t)) return BigInt(t);
	} else if (type === 'datetime') {
		const ms = Date.parse(s);
		if (!Number.isNaN(ms)) return ms;
	}
	return s;
}

const collator = new Intl.Collator(undefined, { numeric: true });

/** Empty values first, then numbers (hex as 64-bit and wider), then text. */
function compareKeys(a: SortKey, b: SortKey): number {
	if (a === b) return 0;
	if (a === null) return -1;
	if (b === null) return 1;
	const aText = typeof a === 'string';
	const bText = typeof b === 'string';
	if (!aText && !bText) return a < b ? -1 : a > b ? 1 : 0;
	if (!aText) return -1;
	if (!bText) return 1;
	return collator.compare(a, b);
}

/** Row indices in ascending order of one column; ties keep their row order. */
export function sortedOrder(rows: Record<string, unknown>[], column: Column): number[] {
	const keys = rows.map((r) => sortKey(r[column.key], column.type));
	const order = Array.from(rows, (_, i) => i);
	return order.sort((a, b) => compareKeys(keys[a], keys[b]) || a - b);
}

/** One lowercase string per row holding every cell, searched with `includes`. */
export function searchTexts(rows: Record<string, unknown>[], columns: Column[]): string[] {
	return rows.map((r) => {
		let text = '';
		for (const c of columns) {
			const v = r[c.key];
			if (v == null) continue;
			text += `${typeof v === 'object' ? JSON.stringify(v) : String(v)}\n`;
			if (c.type === 'datetime') text += `${formatCell(v, c.type)}\n`;
		}
		return text.toLowerCase();
	});
}

/**
 * The rows to show, as indices: `order` (all rows in row order when null)
 * narrowed to those whose search text holds `query`. Null means every row in
 * row order, so an unsorted, unfiltered table allocates nothing.
 */
export function visibleRows(
	order: number[] | null,
	texts: () => string[],
	query: string
): number[] | null {
	const q = query.trim().toLowerCase();
	if (!q) return order;
	const t = texts();
	if (order) return order.filter((i) => t[i].includes(q));
	const out: number[] = [];
	for (let i = 0; i < t.length; i++) if (t[i].includes(q)) out.push(i);
	return out;
}
