import type {
	ArtifactAction,
	ArtifactMatch,
	ArtifactRelation,
	ArtifactRule,
	ChildDetonate,
	DetonateMode,
	Platform,
	SubmissionFields,
	SubmissionParams,
	TaskVisibility
} from '#lib/api/types.ts';

/** Where the sample runs when the user picks it instead of leaving it to the detonation profiles. */
export interface MachineTarget {
	label: string;
	platform: Platform;
	/** Null: any machine of the platform. */
	machineId: number | null;
	snapshotId: string | null;
	/** Guest plugins in the snapshot; empty when no snapshot is chosen. */
	guestPlugins: string[];
}

export type PluginParamValue = boolean | number | string | string[];

export type RuleRelation = Exclude<ArtifactRelation, 'root'>;

/** Relations a plugin may give the artifacts it emits, which artifact rules can match. */
export const RULE_RELATIONS: RuleRelation[] = [
	'extracted',
	'dropped',
	'unpacked',
	'memdump',
	'downloaded',
	'pcap',
	'output',
	'telemetry'
];

/** One artifact rule as the editor holds it; empty and null fields are left out when sent. */
export interface ArtifactRuleConfig {
	relation: RuleRelation[];
	source: string[];
	name: string[];
	/** Regular expression over the artifact type; '' for any. */
	type: string;
	maxDepth: number | null;
	/** Bytes. */
	maxSize: number | null;
	/** Whether the emitting plugin asked for analysis; null for either. */
	requested: boolean | null;
	action: ArtifactAction;
	detonate: ChildDetonate;
	/** Null: the task's plugins. */
	plugins: string[] | null;
	excludedPlugins: string[];
}

export function emptyRule(): ArtifactRuleConfig {
	return {
		relation: [],
		source: [],
		name: [],
		type: '',
		maxDepth: null,
		maxSize: null,
		requested: null,
		action: 'plugin',
		detonate: 'auto',
		plugins: null,
		excludedPlugins: []
	};
}

/** Whether a rule's matching artifacts are analysed, so detonation and plugins apply. */
export function analysesMatches(r: ArtifactRuleConfig): boolean {
	return r.action !== 'store' && r.action !== 'discard';
}

/** Whether a rule matches every artifact. */
export function matchesEverything(r: ArtifactRuleConfig): boolean {
	return Object.keys(toArtifactMatch(r)).length === 0;
}

function toArtifactMatch(r: ArtifactRuleConfig): ArtifactMatch {
	const type = r.type.trim();
	return {
		...(r.relation.length > 0 && { relation: r.relation }),
		...(r.source.length > 0 && { source: r.source }),
		...(r.name.length > 0 && { name: r.name }),
		...(type && { type }),
		...(r.maxDepth !== null && { max_depth: r.maxDepth }),
		...(r.maxSize !== null && { max_size: r.maxSize }),
		...(r.requested !== null && { requested: r.requested })
	};
}

/**
 * The rule as sent: default and empty fields left out. `runs` is whether the
 * sample may detonate; without it `detonate` is left out, since the server
 * refuses `profile` and `submission` with `detonate = never`.
 */
export function toArtifactRule(r: ArtifactRuleConfig, runs: boolean): ArtifactRule {
	const analysed = analysesMatches(r);
	return {
		match: toArtifactMatch(r),
		...(r.action !== 'plugin' && { action: r.action }),
		...(runs && analysed && r.detonate !== 'auto' && { detonate: r.detonate }),
		...(analysed && r.plugins !== null && { plugins: r.plugins }),
		...(analysed && r.excludedPlugins.length > 0 && { excluded_plugins: r.excludedPlugins })
	};
}

/**
 * `rules` plus a rule running files whose name matches `globs` with the
 * submission's settings, and a final rule running nothing else (unless the
 * last rule already is one).
 */
export function withOnlyMatching(
	rules: ArtifactRuleConfig[],
	globs: string[]
): ArtifactRuleConfig[] {
	const last = rules.at(-1);
	const hasCatchAll = last !== undefined && matchesEverything(last) && last.detonate === 'never';
	const picked: ArtifactRuleConfig = { ...emptyRule(), name: globs, detonate: 'submission' };
	const rest = hasCatchAll ? rules.slice(0, -1) : rules;
	const catchAll = hasCatchAll ? last : { ...emptyRule(), detonate: 'never' as const };
	return [...rest, picked, catchAll];
}

/** The options of one submission. Nullable fields are "let the server decide". */
export interface SubmissionConfig {
	detonate: DetonateMode;
	target: MachineTarget | null;
	/** Seconds. Only applies with a `target`: a detonation profile has its own time limit. */
	timeout: number | null;
	package: string | null;
	/** Export the `dll` package calls. */
	packageFunction: string;
	args: string[];
	cwd: string;
	/** `NAME=value` entries. */
	env: string[];
	/** Host plugins turned off. */
	excludedHost: string[];
	/** Guest plugins of the target's snapshot turned off. */
	excludedGuest: string[];
	/** Plugin settings that differ from their default, by plugin and parameter. */
	pluginParams: Record<string, Record<string, PluginParamValue>>;
	/** Ordered rules for child artifacts; the first match decides. */
	artifactRules: ArtifactRuleConfig[];
	maxDetonations: number | null;
	passwords: string[];
	detonateAlone: boolean;
	deepScan: boolean;
	ignoreCache: boolean;
	ignoreSize: boolean;
	/** Seconds. */
	deadline: number | null;
	visibility: TaskVisibility | null;
	priority: number;
	tags: string[];
}

export function defaultConfig(): SubmissionConfig {
	return {
		detonate: 'auto',
		target: null,
		timeout: null,
		package: null,
		packageFunction: '',
		args: [],
		cwd: '',
		env: [],
		excludedHost: [],
		excludedGuest: [],
		pluginParams: {},
		artifactRules: [],
		maxDetonations: null,
		passwords: [],
		detonateAlone: false,
		deepScan: false,
		ignoreCache: false,
		ignoreSize: false,
		deadline: null,
		visibility: null,
		priority: 2,
		tags: []
	};
}

/** Splits a `NAME=value` entry; null when it has no name. */
export function parseEnv(entry: string): [string, string] | null {
	const at = entry.indexOf('=');
	const name = entry.slice(0, at).trim();
	return at > 0 && name ? [name, entry.slice(at + 1)] : null;
}

/** The `params` object of a submission. Options left at their default are omitted. */
export function toSubmissionParams(c: SubmissionConfig): SubmissionParams {
	const runs = c.detonate !== 'never';
	const env = Object.fromEntries(c.env.map(parseEnv).filter((e) => e !== null));
	const cwd = c.cwd.trim();
	const fn = c.packageFunction.trim();
	const detonation: SubmissionParams['detonation'] = runs
		? {
				...(c.package && { package: c.package }),
				...(c.package === 'dll' && fn && { package_params: { function: fn } }),
				...(c.args.length > 0 && { args: c.args }),
				...(cwd && { cwd }),
				...(Object.keys(env).length > 0 && { env })
			}
		: {};
	return {
		...(c.detonate !== 'auto' && { detonate: c.detonate }),
		...(c.artifactRules.length > 0 && {
			artifact_rules: c.artifactRules.map((r) => toArtifactRule(r, runs))
		}),
		...(runs && c.maxDetonations !== null && { max_detonations: c.maxDetonations }),
		...(runs && c.detonateAlone && { detonate_alone: true }),
		...(c.deepScan && { deep_scan: true }),
		...(c.ignoreCache && { ignore_cache: true }),
		...(c.ignoreSize && { ignore_size: true }),
		...(c.deadline !== null && { deadline_secs: c.deadline }),
		...(c.passwords.length > 0 && { initial_data: { passwords: c.passwords } }),
		...(Object.keys(c.pluginParams).length > 0 && { plugin_params: c.pluginParams }),
		...(Object.keys(detonation).length > 0 && { detonation })
	};
}

/** The request fields of a submission, for a file, a URL or a stored sample. */
export function toSubmissionFields(c: SubmissionConfig): SubmissionFields {
	const params = toSubmissionParams(c);
	const target = c.detonate === 'never' ? null : c.target;
	// `excluded_plugins` does not reach guest plugins: turning one off means
	// naming the ones that stay. Host plugins are unaffected by such a list.
	const guests =
		target && target.guestPlugins.some((p) => c.excludedGuest.includes(p))
			? target.guestPlugins.filter((p) => !c.excludedGuest.includes(p))
			: [];
	return {
		priority: c.priority,
		...(target && { platform: target.platform }),
		...(target && target.machineId !== null && { machine_id: target.machineId }),
		...(target && target.snapshotId !== null && { snapshot_id: target.snapshotId }),
		...(target && c.timeout !== null && { timeout: c.timeout }),
		...(guests.length > 0 && { plugins: guests.join(',') }),
		...(c.excludedHost.length > 0 && { excluded_plugins: c.excludedHost.join(',') }),
		...(c.tags.length > 0 && { tags: c.tags.join(',') }),
		...(c.visibility && { visibility: c.visibility }),
		...(Object.keys(params).length > 0 && { params })
	};
}
