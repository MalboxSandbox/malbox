import type { SearchFieldInfo, SearchIndex } from '#lib/api/types.ts';
import { kindLabel } from '#lib/indicators/kinds.ts';
import { isComparison, type Filter } from './query';

export const INDICES: readonly SearchIndex[] = ['samples', 'tasks', 'results'];

/** Result tab labels: indices named for what a researcher looks for. */
export const TAB_LABELS: Record<SearchIndex, string> = {
	samples: 'Samples',
	tasks: 'Runs',
	results: 'Findings'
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
	ttp: 'ATT&CK technique',
	confidence: 'Confidence',
	tag: 'Tag',
	score: 'Score',
	size: 'Size (bytes)',
	sha256: 'SHA256',
	sha1: 'SHA1',
	md5: 'MD5',
	sha512: 'SHA512',
	ssdeep: 'ssdeep',
	magic: 'Magic',
	target: 'Target',
	task_count: 'Runs',
	error_count: 'Errors',
	artifact_count: 'Artifacts',
	plugin_version: 'Plugin version',
	summary: 'Summary',
	completed: 'Completed',
	partial: 'Partial'
};

/** What the main date field means on each tab. */
const DATE_LABELS: Record<SearchIndex, string> = {
	samples: 'First seen',
	tasks: 'Created',
	results: 'Found'
};

/** Quick date windows for the `created` field. */
export const DATE_PRESETS: [string, string][] = [
	['>now-1d', 'Last 24 hours'],
	['>now-7d', 'Last 7 days'],
	['>now-30d', 'Last 30 days']
];

/** Indicator kinds whose top values load with the results; the rest load when opened. */
export const PRELOADED_INDICATORS = [
	'network.domain',
	'network.ipv4',
	'network.url',
	'detection.yara_rule',
	'attribution.family'
];

/** Indicator kinds grouped by topic for the filter rail. */
export const INDICATOR_GROUPS: { title: string; test: (kind: string) => boolean }[] = [
	{ title: 'Network', test: (k) => k.startsWith('network.') },
	{ title: 'Host', test: (k) => k.startsWith('host.') },
	{ title: 'Files and hashes', test: (k) => k.startsWith('file.') || k.startsWith('hash.') },
	{ title: 'Detections', test: (k) => k.startsWith('detection.') },
	{ title: 'Attribution', test: (k) => k.startsWith('attribution.') },
	{ title: 'Other', test: () => true }
];

/** Regular fields the rail shows with counts: facetable, not indicators, verdict first. */
export function railFacetFields(fields: SearchFieldInfo[]): string[] {
	const names = fields.filter((f) => f.facetable && !f.indicator).map((f) => f.name);
	return names.sort((a, z) => Number(z === 'verdict') - Number(a === 'verdict'));
}

/** Fields offered by "Add a filter": everything else a user can type a value for. */
export function typedFilterFields(fields: SearchFieldInfo[]): SearchFieldInfo[] {
	const skip = new Set(['id', 'task_id', 'artifact_id', 'created', 'score', 'partial']);
	return fields.filter((f) => !skip.has(f.name) && !(f.facetable && !f.indicator) && !f.indicator);
}

/** Enum-like fields whose values read better capitalized. */
const CAPITALIZED = new Set(['verdict', 'status', 'platform', 'source', 'confidence']);

export function fieldLabel(field: string, index?: SearchIndex): string {
	if (field === 'created' && index) return DATE_LABELS[index];
	if (FIELD_LABELS[field]) return FIELD_LABELS[field];
	if (field.includes('.')) {
		const label = kindLabel(field);
		return label.charAt(0).toUpperCase() + label.slice(1);
	}
	return field;
}

const OPS: Record<string, string> = { '>=': '≥', '<=': '≤', '>': '>', '<': '<' };

/** Chip text for a range filter: `Score ≥ 80`, `First seen in the last 7 days`. */
export function rangeLabel(
	f: Filter,
	index: SearchIndex
): { field: string; op: string; value: string } {
	const field = fieldLabel(f.field, index);
	const preset = DATE_PRESETS.find(([v]) => v === f.value);
	if (preset) return { field, op: 'in the', value: preset[1].toLowerCase() };
	const m = f.value.match(/^(>=|<=|>|<)(.*)$/);
	return m ? { field, op: OPS[m[1]], value: m[2] } : { field, op: 'is', value: f.value };
}

export { isComparison };

export function valueLabel(field: string, value: string): string {
	if (field === 'verdict' && value === 'unknown') return 'No verdict';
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
