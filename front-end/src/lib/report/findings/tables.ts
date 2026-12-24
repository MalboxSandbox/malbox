import type { Block, Column } from '#lib/api/types.ts';
import type { ReportSectionView } from '#lib/report/model.ts';
import { formatCell } from '#lib/report/table.ts';

/**
 * Finds the tables the finding components can draw. A table is recognised by
 * its topic and its column keys, never by the plugin that sent it, so any
 * plugin that reports these columns gets the same view. The columns are
 * documented in docs/reference/plugins/results.mdx.
 */
export type TableKind =
	| 'files'
	| 'registry'
	| 'network'
	| 'detections'
	| 'patterns'
	| 'matches'
	| 'metadata';

type TableBlock = Extract<Block, { type: 'table' }>;
export type TableRow = Record<string, unknown>;

/** A recognised table with the report it came from. */
export interface FindingTable {
	kind: TableKind;
	/** The report's `pluginKey`: rows of one report share a clock. */
	report: string;
	/** What watched the sample: the collector whose data was read, else the plugin. */
	seenBy: string;
	columns: Column[];
	rows: TableRow[];
}

/** Topics whose tables are merged into one component, and what they may hold. */
const TOPIC_KINDS: Record<string, TableKind[]> = {
	detections: ['patterns', 'matches', 'metadata', 'detections'],
	network: ['network'],
	filesystem: ['files'],
	registry: ['registry']
};

export function hasFindings(topic: string): boolean {
	return Object.hasOwn(TOPIC_KINDS, topic);
}

/** Each kind's columns: all of `needs`, one of `any` when given. */
const COLUMNS: Record<TableKind, { needs: string[]; any?: string[]; not?: string[] }> = {
	files: { needs: ['path', 'time'] },
	registry: { needs: ['key', 'time'] },
	network: { needs: ['kind', 'destination'] },
	patterns: { needs: ['rule', 'pattern', 'count'], not: ['offset'] },
	matches: { needs: ['rule', 'pattern', 'offset'] },
	metadata: { needs: ['rule', 'key', 'value'] },
	detections: { needs: ['rule'], any: ['level', 'severity', 'score', 'namespace'] }
};

export function tableKind(topic: string, block: Block): TableKind | null {
	if (block.type !== 'table' || !hasFindings(topic)) return null;
	const keys = new Set(block.columns.map((c) => c.key));
	const fits = (kind: TableKind) => {
		const { needs, any, not } = COLUMNS[kind];
		return (
			needs.every((k) => keys.has(k)) &&
			(!any || any.some((k) => keys.has(k))) &&
			!not?.some((k) => keys.has(k))
		);
	};
	return TOPIC_KINDS[topic].find(fits) ?? null;
}

export function readTable(
	kind: TableKind,
	block: TableBlock,
	section: Pick<ReportSectionView, 'pluginKey' | 'by'>
): FindingTable {
	return {
		kind,
		report: section.pluginKey,
		// `Behaviour detector · Rustinel` read what Rustinel recorded.
		seenBy: section.by.split(' · ').pop() ?? section.by,
		columns: block.columns,
		rows: block.rows
	};
}

/** A cell as text; null when the row has none. */
export function text(row: TableRow, ...keys: string[]): string | null {
	for (const key of keys) {
		const v = row[key];
		if (v !== null && v !== undefined && v !== '') return String(v);
	}
	return null;
}

/** A cell as a number, `0x…` included; null when it is not one. */
export function number(row: TableRow, key: string): number | null {
	const v = text(row, key);
	const n = v === null ? NaN : Number(v);
	return Number.isFinite(n) ? n : null;
}

/** The columns a component has no place of its own for, so its details still show them. */
export function extras(table: FindingTable, row: TableRow, known: string[]): [string, string][] {
	return table.columns
		.filter((c) => !known.includes(c.key) && text(row, c.key) !== null)
		.map((c) => [c.label, formatCell(row[c.key], c.type)]);
}
