import type { SearchIndex } from '#lib/api/types.ts';

export const INDICES: readonly SearchIndex[] = ['samples', 'tasks', 'results'];

/** Result tab labels: indices named for what a researcher looks for. */
export const TAB_LABELS: Record<SearchIndex, string> = {
	samples: 'Samples',
	tasks: 'Runs',
	results: 'Findings'
};

/** Fields the filter rail offers per tab. */
export const FACETS: Record<SearchIndex, string[]> = {
	samples: ['verdict', 'type', 'plugin'],
	tasks: ['status', 'verdict', 'platform', 'owner'],
	results: ['verdict', 'plugin', 'label', 'source', 'type']
};

export const FIELD_LABELS: Record<string, string> = {
	verdict: 'Verdict',
	type: 'Type',
	plugin: 'Plugin',
	label: 'Label',
	source: 'Source',
	status: 'Status',
	platform: 'Platform',
	owner: 'Submitted by',
	ttp: 'ATT&CK technique'
};

/** Enum-like fields whose values read better capitalized. */
const CAPITALIZED = new Set(['verdict', 'status', 'platform', 'source', 'confidence']);

export function fieldLabel(field: string): string {
	return FIELD_LABELS[field] ?? field;
}

export function valueLabel(field: string, value: string): string {
	return CAPITALIZED.has(field) ? value.charAt(0).toUpperCase() + value.slice(1) : value;
}

export interface TabTotal {
	value: number;
	relation: 'eq' | 'gte';
}

export function totalLabel(t: TabTotal | null | undefined): string {
	if (!t) return '';
	return `${t.relation === 'gte' ? '≥' : ''}${t.value.toLocaleString('en-US')}`;
}
