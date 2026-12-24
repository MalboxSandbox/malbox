import type { Block } from '#lib/api/types.ts';
import type { ListState } from './rows.ts';
import { readTable, tableKind, type FindingTable } from './tables.ts';

/** Shared by this folder's tests. */

/** A table block with a column for every key of its rows. */
export function tableBlock(rows: Record<string, unknown>[]): Extract<Block, { type: 'table' }> {
	const keys = [...new Set(rows.flatMap((r) => Object.keys(r)))];
	return { type: 'table', columns: keys.map((key) => ({ key, label: key })), rows };
}

export function table(
	topic: string,
	rows: Record<string, unknown>[],
	report = 'monitor',
	by = 'Monitor'
): FindingTable {
	const block = tableBlock(rows);
	return readTable(tableKind(topic, block)!, block, { pluginKey: report, by });
}

export function listState(change: Partial<ListState> = {}): ListState {
	return {
		view: 'tree',
		scope: 'sample',
		query: '',
		kind: '',
		open: {},
		more: {},
		sort: '',
		desc: false,
		...change
	};
}
