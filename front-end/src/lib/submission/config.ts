import type {
	ChildDetonation,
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
	detonateChildren: ChildDetonation;
	maxDetonations: number | null;
	pick: string[];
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
		detonateChildren: 'extracted',
		maxDetonations: null,
		pick: [],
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
	// The back-end rejects `pick` when nothing extracted may be detonated.
	const pick = c.detonateChildren === 'none' ? [] : c.pick;
	const detonation: SubmissionParams['detonation'] = runs
		? {
				...(c.package && { package: c.package }),
				...(c.package === 'dll' && fn && { package_params: { function: fn } }),
				...(c.args.length > 0 && { args: c.args }),
				...(cwd && { cwd }),
				...(Object.keys(env).length > 0 && { env }),
				...(pick.length > 0 && { pick })
			}
		: {};
	return {
		...(c.detonate !== 'auto' && { detonate: c.detonate }),
		...(runs && c.detonateChildren !== 'extracted' && { detonate_children: c.detonateChildren }),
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
