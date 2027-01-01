import type { TaskTree } from '#lib/api/types.ts';
import {
	emptyRule,
	matchesEverything,
	type ArtifactRuleConfig,
	type RuleRelation,
	type SubmissionConfig
} from './config.ts';

export const RELATION_LABELS: Record<RuleRelation, string> = {
	extracted: 'Extracted',
	dropped: 'Dropped',
	unpacked: 'Unpacked',
	memdump: 'Memory dump',
	downloaded: 'Downloaded',
	pcap: 'Network capture',
	output: 'Other output',
	telemetry: 'Telemetry'
};

/** Common kinds of file, as patterns over the artifact type. */
export const FILE_TYPES: { value: string; label: string }[] = [
	{ value: 'executable/windows/.*', label: 'Windows programs' },
	{ value: 'executable/linux/.*', label: 'Linux programs' },
	{ value: 'installer/.*', label: 'Installers' },
	{ value: 'code/.*', label: 'Scripts' },
	{ value: 'document/office/.*', label: 'Office documents' },
	{ value: 'document/pdf(/.*)?', label: 'PDF documents' },
	{ value: 'archive/.*', label: 'Archives' },
	{ value: 'image/.*', label: 'Images' },
	{ value: 'shortcut/.*', label: 'Shortcuts' }
];

export type ConditionId = keyof Pick<
	ArtifactRuleConfig,
	'name' | 'types' | 'relation' | 'source' | 'maxSize' | 'maxDepth' | 'requested'
>;

export interface Condition {
	id: ConditionId;
	label: string;
	example: string;
	/** What it starts as; lists start empty. */
	start: Partial<ArtifactRuleConfig>;
}

const MB = 1024 * 1024;

/** What a rule can match on, in the order the editor shows it. */
export const CONDITIONS: Condition[] = [
	{ id: 'name', label: 'Name', example: '*.exe', start: {} },
	{ id: 'types', label: 'File type', example: 'Scripts', start: {} },
	{ id: 'relation', label: 'Found as', example: 'Dropped', start: {} },
	{ id: 'source', label: 'From plugin', example: 'cape-monitor', start: {} },
	{ id: 'maxSize', label: 'Size, at most', example: '50 MB', start: { maxSize: 50 * MB } },
	{ id: 'maxDepth', label: 'Levels deep, at most', example: '1', start: { maxDepth: 1 } },
	{
		id: 'requested',
		label: 'Plugin asked for analysis',
		example: 'Yes or no',
		start: { requested: true }
	}
];

/** Whether the rule uses the condition. */
export function hasCondition(r: ArtifactRuleConfig, id: ConditionId): boolean {
	const value = r[id];
	return Array.isArray(value) ? value.length > 0 : value !== null;
}

/** The patch taking the condition out of a rule. */
export function clearedCondition(id: ConditionId): Partial<ArtifactRuleConfig> {
	return { [id]: emptyRule()[id] };
}

export type SizeUnit = 'KB' | 'MB';
export const SIZE_UNITS: Record<SizeUnit, number> = { KB: 1024, MB };

/** Bytes as the number and unit the editor shows. */
export function sizeParts(bytes: number): { amount: number; unit: SizeUnit } {
	const unit = bytes >= MB ? 'MB' : 'KB';
	return { amount: Number((bytes / SIZE_UNITS[unit]).toFixed(2)), unit };
}

const typeLabel = (pattern: string) =>
	FILE_TYPES.find((t) => t.value === pattern)?.label ?? pattern;

/** The condition's value in a few words; '' when the rule does not use it. */
export function conditionText(r: ArtifactRuleConfig, id: ConditionId): string {
	if (!hasCondition(r, id)) return '';
	switch (id) {
		case 'types':
			return r.types.map(typeLabel).join(', ');
		case 'relation':
			return r.relation.map((x) => RELATION_LABELS[x]).join(', ');
		case 'maxSize': {
			const { amount, unit } = sizeParts(r.maxSize ?? 0);
			return `${amount} ${unit}`;
		}
		case 'maxDepth':
			return String(r.maxDepth);
		case 'requested':
			return r.requested ? 'Yes' : 'No';
		default:
			return r[id].join(', ');
	}
}

/** Which files a rule is for, outside the editor: `*.exe, up to 50 MB`. */
export function describeConditions(r: ArtifactRuleConfig): string {
	const say: Partial<Record<ConditionId, (text: string) => string>> = {
		source: (t) => `from ${t}`,
		maxSize: (t) => `up to ${t}`,
		maxDepth: (t) => (t === '1' ? '1 level deep' : `up to ${t} levels deep`),
		requested: () => (r.requested ? 'plugin asked' : 'plugin did not ask')
	};
	return CONDITIONS.filter(({ id }) => hasCondition(r, id))
		.map(({ id }) => say[id]?.(conditionText(r, id)) ?? conditionText(r, id))
		.join(', ');
}

/** A ready-made start for a rule, and what it sets for files no rule matches. */
export interface RuleStart {
	id: string;
	label: string;
	description: string;
	rule: Partial<ArtifactRuleConfig>;
	otherFiles?: Partial<SubmissionConfig['otherFiles']>;
	/** The condition to fill in first; null leaves the choice open. */
	first: ConditionId | null;
	/** Only makes sense when the sample may run. */
	runs?: boolean;
}

export const RULE_STARTS: RuleStart[] = [
	{
		id: 'analyze',
		label: 'Only analyze some files',
		description: 'Store the rest',
		rule: { action: 'analyze' },
		otherFiles: { action: 'store' },
		first: 'name'
	},
	{
		id: 'run',
		label: 'Only run some files',
		description: 'Never run the rest',
		rule: { action: 'analyze', detonate: 'submission' },
		otherFiles: { detonate: 'never' },
		first: 'name',
		runs: true
	},
	{
		id: 'skip',
		label: 'Skip some files',
		description: 'Discard them',
		rule: { action: 'discard' },
		first: 'name'
	},
	{
		id: 'empty',
		label: 'Something else',
		description: 'Start with an empty rule',
		rule: { action: 'analyze' },
		first: null
	}
];

/** `c` with a new last rule from `start`. */
export function withRuleStart(c: SubmissionConfig, start: RuleStart): SubmissionConfig {
	return {
		...c,
		artifactRules: [...c.artifactRules, { ...emptyRule(), ...start.rule }],
		otherFiles: { ...c.otherFiles, ...start.otherFiles }
	};
}

/** `rules` with the one at `from` moved to `to`. */
export function moveRule(
	rules: ArtifactRuleConfig[],
	from: number,
	to: number
): ArtifactRuleConfig[] {
	return rules.toSpliced(from, 1).toSpliced(to, 0, rules[from]);
}

// ---- which files of an earlier run the rules match ----

/** What rules can see of a file an earlier run found. */
export interface FoundFile {
	name: string;
	relation: string;
	source: string | null;
	type: string;
	depth: number;
	size: number;
}

/** The files a run found in the sample. */
export function foundFiles(tree: TaskTree): FoundFile[] {
	return tree.artifacts
		.filter((a) => a.id !== tree.root_artifact_id && a.relation !== 'root')
		.map((a) => {
			const edges = tree.edges.filter((e) => e.child_artifact_id === a.id);
			const edge = edges.find((e) => e.relation === a.relation && e.name === a.name) ?? edges[0];
			return {
				name: a.name,
				relation: a.relation,
				source: edge?.source_plugin ?? null,
				type: a.artifact_type,
				depth: a.depth,
				size: a.size_bytes
			};
		});
}

const literal = (s: string) => s.replace(/[.*+?^${}()|[\]\\/-]/g, '\\$&');

/** The server's name globs (`*`, `?`, `[ab]`, `[!ab]`, `{a,b}`, `\` escapes) as a regular expression. */
function globRegex(glob: string): RegExp | null {
	let out = '';
	let braces = 0;
	for (let i = 0; i < glob.length; i++) {
		const ch = glob[i];
		if (ch === '*') out += '.*';
		else if (ch === '?') out += '.';
		else if (ch === '\\' && i + 1 < glob.length) out += literal(glob[++i]);
		else if (ch === '[') {
			const negated = glob[i + 1] === '!' || glob[i + 1] === '^';
			const from = i + (negated ? 2 : 1);
			// A `]` right after the bracket is one of the characters.
			const end = glob.indexOf(']', from + 1);
			if (end === -1) return null;
			out += `[${negated ? '^' : ''}${glob.slice(from, end).replace(/[\\\]^[]/g, '\\$&')}]`;
			i = end;
		} else if (ch === '{') {
			braces++;
			out += '(?:';
		} else if (ch === '}' && braces > 0) {
			braces--;
			out += ')';
		} else out += ch === ',' && braces > 0 ? '|' : literal(ch);
	}
	return compiled(out, 'is');
}

function compiled(pattern: string, flags = ''): RegExp | null {
	try {
		return new RegExp(`^(?:${pattern})$`, flags);
	} catch {
		return null;
	}
}

/** Whether the file meets the rule; null when that cannot be told here. */
function matcher(r: ArtifactRuleConfig): (f: FoundFile) => boolean | null {
	const names = r.name.map(globRegex);
	const type = r.types.length > 0 ? compiled(r.types.join('|')) : null;
	return (f) => {
		// Only a rule naming a relation or a type can apply to the sandbox's own recordings.
		if (r.relation.length === 0 && r.types.length === 0 && f.relation === 'telemetry') {
			return false;
		}
		if (r.relation.length > 0 && !r.relation.some((x) => x === f.relation)) return false;
		if (r.source.length > 0 && !(f.source && r.source.includes(f.source))) return false;
		if (r.maxDepth !== null && f.depth > r.maxDepth) return false;
		if (r.maxSize !== null && f.size > r.maxSize) return false;
		if (type && !type.test(f.type)) return false;
		const base = f.name.split(/[/\\]/).at(-1) ?? f.name;
		if (names.length > 0 && !names.some((n) => n?.test(f.name) || n?.test(base))) {
			return names.includes(null) ? null : false;
		}
		// The API does not say what the plugin asked for, and the server may
		// know regular expressions the browser does not.
		return r.requested !== null || (r.types.length > 0 && !type) ? null : true;
	};
}

/**
 * How many of `files` each rule decides, and how many no rule matches;
 * telemetry no rule matches is in neither. Null where a rule before it, or the
 * rule itself, depends on something the run does not tell.
 */
export function ruleCounts(
	rules: ArtifactRuleConfig[],
	files: FoundFile[]
): { rules: (number | null)[]; other: number | null } {
	const tests = rules.map((r) => (matchesEverything(r) ? () => false : matcher(r)));
	const counts: (number | null)[] = [...rules.map(() => 0), 0];
	const unknown = new Set<number>();
	for (const file of files) {
		let unsure = false;
		let at = rules.length;
		for (const [i, test] of tests.entries()) {
			const met = test(file);
			if (met === null) {
				unknown.add(i);
				unsure = true;
			} else if (met) {
				at = i;
				break;
			}
		}
		if (at === rules.length && file.relation === 'telemetry') continue;
		if (unsure) unknown.add(at);
		counts[at] = (counts[at] ?? 0) + 1;
	}
	const shown = counts.map((n, i) => (unknown.has(i) ? null : n));
	return { rules: shown.slice(0, -1), other: shown.at(-1) ?? null };
}
