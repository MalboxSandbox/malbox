import type { AvailablePlugins, PluginParameter } from '#lib/api/types.ts';
import {
	analysesMatches,
	defaultConfig,
	emptyRule,
	matchesEverything,
	otherFilesRule,
	parseEnv,
	type ArtifactRuleConfig,
	type PluginParamValue,
	type SubmissionConfig
} from './config.ts';
import { describeConditions } from './rules.ts';

export type SectionId = 'environment' | 'plugins' | 'files' | 'analysis' | 'details';

export const SECTIONS: { id: SectionId; label: string }[] = [
	{ id: 'environment', label: 'Environment' },
	{ id: 'plugins', label: 'Plugins' },
	{ id: 'files', label: 'Extracted files' },
	{ id: 'analysis', label: 'Analysis' },
	{ id: 'details', label: 'Details' }
];

export interface Choice {
	value: string;
	label: string;
	/** A line under the label. */
	description?: string;
	group?: string;
}

/** How an option is edited. Values travel as the control's own type. */
export type Control =
	| { kind: 'segments'; choices: Choice[] }
	| { kind: 'select'; choices: Choice[] }
	| { kind: 'switch' }
	| { kind: 'number'; placeholder: string }
	| { kind: 'text'; placeholder: string }
	| {
			kind: 'list';
			placeholder: string;
			/** Whether a comma ends an entry, as Enter does. */
			commas?: boolean;
			/** Refuses an entry that cannot be sent. */
			accepts?: (entry: string) => boolean;
	  };

export type OptionValue = string | number | boolean | string[];

export interface Option {
	id: string;
	section: SectionId;
	/** Heading the option sits under within its section. */
	group?: string;
	/** The plugin a plugin setting belongs to. */
	plugin?: string;
	label: string;
	description?: string;
	control: Control;
	get: (c: SubmissionConfig) => OptionValue;
	set: (c: SubmissionConfig, value: OptionValue) => SubmissionConfig;
	reset: (c: SubmissionConfig) => SubmissionConfig;
	changed: (c: SubmissionConfig) => boolean;
	/** Whether the option has any effect with the other options as they are. */
	applies: (c: SubmissionConfig) => boolean;
	/** The current value in words. */
	text: (c: SubmissionConfig) => string;
}

const DEFAULTS = defaultConfig();
const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);
const runs = (c: SubmissionConfig) => c.detonate !== 'never';

function valueText(control: Control, value: OptionValue): string {
	if (control.kind === 'segments' || control.kind === 'select')
		return control.choices.find((o) => o.value === value)?.label ?? String(value);
	if (typeof value === 'boolean') return value ? 'on' : 'off';
	return Array.isArray(value) ? value.join(', ') : String(value);
}

interface Spec<K extends keyof SubmissionConfig> {
	key: K;
	section: SectionId;
	group?: string;
	label: string;
	control: Control;
	applies?: (c: SubmissionConfig) => boolean;
	/** Conversions between the stored value and the control's; identity when absent. */
	read?: (value: SubmissionConfig[K]) => OptionValue;
	write?: (value: OptionValue) => SubmissionConfig[K];
}

function option<K extends keyof SubmissionConfig>(spec: Spec<K>): Option {
	const { key, control, applies = () => true } = spec;
	const read = spec.read ?? ((v: SubmissionConfig[K]) => v as OptionValue);
	const write = spec.write ?? ((v: OptionValue) => v as SubmissionConfig[K]);
	return {
		id: key,
		section: spec.section,
		group: spec.group,
		label: spec.label,
		control,
		get: (c) => read(c[key]),
		set: (c, value) => ({ ...c, [key]: write(value) }),
		reset: (c) => ({ ...c, [key]: DEFAULTS[key] }),
		changed: (c) => !same(c[key], DEFAULTS[key]),
		applies,
		text: (c) => valueText(control, read(c[key]))
	};
}

/** A nullable number behind a select, with '' for "let the server decide". */
const nullableNumber = {
	read: (v: number | null) => (v === null ? '' : String(v)),
	write: (v: OptionValue) => (v === '' ? null : Number(v))
};
const nullableText = {
	read: (v: string | null) => v ?? '',
	write: (v: OptionValue) => (v === '' ? null : String(v))
};
const inverted = { read: (v: boolean) => !v, write: (v: OptionValue) => !v };

const PACKAGES: Choice[] = [
	{ value: '', label: 'Automatic' },
	{ value: 'open', label: 'Default app' },
	{ value: 'exe', label: 'Program', group: 'Windows' },
	{ value: 'dll', label: 'DLL', group: 'Windows' },
	{ value: 'powershell', label: 'PowerShell', group: 'Windows' },
	{ value: 'wscript', label: 'Script host', group: 'Windows' },
	{ value: 'batch', label: 'Batch file', group: 'Windows' },
	{ value: 'hta', label: 'HTML application', group: 'Windows' },
	{ value: 'msi', label: 'Installer', group: 'Windows' },
	{ value: 'elf', label: 'Program (ELF)', group: 'Linux' },
	{ value: 'shell', label: 'Shell script', group: 'Linux' },
	{ value: 'python', label: 'Python script', group: 'Linux' }
];

/** Every option except the machine and the plugins, which need the server's lists. */
export const OPTIONS: Option[] = [
	option({
		key: 'detonate',
		section: 'environment',
		label: 'Run the sample',
		control: {
			kind: 'segments',
			choices: [
				{ value: 'auto', label: 'Automatic' },
				{ value: 'always', label: 'Always' },
				{ value: 'never', label: 'Never' }
			]
		}
	}),
	option({
		key: 'timeout',
		section: 'environment',
		label: 'Time limit',
		control: {
			kind: 'select',
			choices: [
				{ value: '60', label: '1 min' },
				{ value: '120', label: '2 min' },
				{ value: '', label: '5 min' },
				{ value: '600', label: '10 min' },
				{ value: '1200', label: '20 min' }
			]
		},
		applies: (c) => runs(c) && c.target !== null,
		...nullableNumber
	}),
	option({
		key: 'package',
		section: 'environment',
		group: 'Launch',
		label: 'Open with',
		control: { kind: 'select', choices: PACKAGES },
		applies: runs,
		...nullableText
	}),
	option({
		key: 'packageFunction',
		section: 'environment',
		group: 'Launch',
		label: 'Function to call',
		control: { kind: 'text', placeholder: 'DllMain' },
		applies: (c) => runs(c) && c.package === 'dll'
	}),
	option({
		key: 'args',
		section: 'environment',
		group: 'Launch',
		label: 'Arguments',
		control: { kind: 'list', placeholder: 'Add an argument' },
		applies: runs
	}),
	option({
		key: 'cwd',
		section: 'environment',
		group: 'Launch',
		label: 'Working folder',
		control: { kind: 'text', placeholder: 'Folder of the sample' },
		applies: runs
	}),
	option({
		key: 'env',
		section: 'environment',
		group: 'Launch',
		label: 'Environment variables',
		control: { kind: 'list', placeholder: 'NAME=value', accepts: (e) => parseEnv(e) !== null },
		applies: runs
	}),
	option({
		key: 'maxDetonations',
		section: 'files',
		label: 'Files to run, at most',
		control: {
			kind: 'select',
			choices: [
				{ value: '', label: 'Server limit' },
				{ value: '1', label: '1' },
				{ value: '2', label: '2' },
				{ value: '3', label: '3' }
			]
		},
		applies: runs,
		...nullableNumber
	}),
	option({
		key: 'passwords',
		section: 'files',
		label: 'Archive passwords',
		control: { kind: 'list', placeholder: 'Add a password' }
	}),
	option({
		key: 'detonateAlone',
		section: 'files',
		label: 'Copy neighbouring files',
		control: { kind: 'switch' },
		applies: runs,
		...inverted
	}),
	option({
		key: 'deepScan',
		section: 'analysis',
		label: 'Deep scan',
		control: { kind: 'switch' }
	}),
	option({
		key: 'ignoreCache',
		section: 'analysis',
		label: 'Reuse earlier results',
		control: { kind: 'switch' },
		...inverted
	}),
	option({
		key: 'ignoreSize',
		section: 'analysis',
		label: 'Analyse oversized files',
		control: { kind: 'switch' }
	}),
	option({
		key: 'deadline',
		section: 'analysis',
		label: 'Stop everything after',
		control: {
			kind: 'select',
			choices: [
				{ value: '', label: 'Server limit' },
				{ value: '900', label: '15 min' },
				{ value: '1800', label: '30 min' },
				{ value: '3600', label: '1 hour' }
			]
		},
		...nullableNumber
	}),
	option({
		key: 'visibility',
		section: 'details',
		label: 'Visibility',
		control: {
			kind: 'segments',
			choices: [
				{ value: '', label: 'Default' },
				{ value: 'private', label: 'Private' },
				{ value: 'instance', label: 'Instance' }
			]
		},
		read: (v) => v ?? '',
		write: (v) => (v === 'private' || v === 'instance' ? v : null)
	}),
	option({
		key: 'priority',
		section: 'details',
		label: 'Priority',
		control: {
			kind: 'segments',
			choices: [
				{ value: '1', label: 'Low' },
				{ value: '2', label: 'Normal' },
				{ value: '3', label: 'High' },
				{ value: '4', label: 'Critical' }
			]
		},
		read: String,
		write: Number
	}),
	option({
		key: 'tags',
		section: 'details',
		label: 'Tags',
		control: { kind: 'list', placeholder: 'Add a tag', commas: true }
	})
];

/** `scan_interval_secs` as "Scan interval secs". */
function parameterLabel(name: string): string {
	const words = name.replaceAll(/[_-]+/g, ' ').trim();
	return words.charAt(0).toUpperCase() + words.slice(1);
}

function parameterControl(p: PluginParameter): Control {
	switch (p.type) {
		case 'bool':
			return { kind: 'switch' };
		case 'int':
			return { kind: 'number', placeholder: String(p.default) };
		case 'list':
			return { kind: 'list', placeholder: 'Add a value' };
		default:
			return { kind: 'text', placeholder: String(p.default) };
	}
}

export function setPluginParam(
	c: SubmissionConfig,
	plugin: string,
	name: string,
	value: PluginParamValue | undefined
): SubmissionConfig {
	const params = { ...c.pluginParams[plugin] };
	if (value === undefined) delete params[name];
	else params[name] = value;
	const pluginParams = { ...c.pluginParams, [plugin]: params };
	if (Object.keys(params).length === 0) delete pluginParams[plugin];
	return { ...c, pluginParams };
}

/** The settings a plugin declares, as options. */
export function pluginOptions(
	plugin: string,
	parameters: Record<string, PluginParameter> | undefined
): Option[] {
	return Object.entries(parameters ?? {}).map(([name, p]) => {
		const control = parameterControl(p);
		const get = (c: SubmissionConfig) => c.pluginParams[plugin]?.[name] ?? p.default;
		return {
			id: `${plugin}.${name}`,
			section: 'plugins',
			plugin,
			label: parameterLabel(name),
			description: p.description ?? undefined,
			control,
			get,
			set: (c, value) =>
				setPluginParam(c, plugin, name, same(value, p.default) ? undefined : value),
			reset: (c) => setPluginParam(c, plugin, name, undefined),
			changed: (c) => c.pluginParams[plugin]?.[name] !== undefined,
			applies: () => true,
			text: (c) => valueText(control, get(c))
		};
	});
}

/** The options matching every word of `query`, by label, description, plugin or parameter name. */
export function findOptions(options: Option[], query: string): Option[] {
	const words = query.toLowerCase().split(/\s+/).filter(Boolean);
	if (words.length === 0) return [];
	return options.filter((o) => {
		const section = SECTIONS.find((s) => s.id === o.section)?.label ?? '';
		const text = [o.label, o.description, o.plugin, o.id, o.group, section].join(' ').toLowerCase();
		return words.every((w) => text.includes(w));
	});
}

/** Turns a plugin on or off. */
export function setPluginEnabled(
	c: SubmissionConfig,
	kind: 'host' | 'guest',
	name: string,
	enabled: boolean
): SubmissionConfig {
	const key = kind === 'host' ? 'excludedHost' : 'excludedGuest';
	const others = c[key].filter((p) => p !== name);
	return { ...c, [key]: enabled ? others : [...others, name] };
}

export interface Change {
	id: string;
	section: SectionId;
	plugin?: string;
	text: string;
	reset: (c: SubmissionConfig) => SubmissionConfig;
}

/** What differs from the defaults and has an effect, in the order of the dialog. */
export function changes(c: SubmissionConfig): Change[] {
	const own = (section: SectionId) =>
		OPTIONS.filter((o) => o.section === section && o.changed(c) && o.applies(c)).map((o) => ({
			id: o.id,
			section,
			text: `${o.label}: ${o.text(c)}`,
			reset: o.reset
		}));
	const target: Change[] =
		c.target && runs(c)
			? [
					{
						id: 'target',
						section: 'environment',
						text: `Machine: ${c.target.label}`,
						reset: (x) => ({ ...x, target: null, excludedGuest: [] })
					}
				]
			: [];
	const off = (kind: 'host' | 'guest', names: string[]): Change[] =>
		names.map((name) => ({
			id: `off:${name}`,
			section: 'plugins',
			plugin: name,
			text: `${name}: off`,
			reset: (x) => setPluginEnabled(x, kind, name, true)
		}));
	const rules: Change[] = c.artifactRules.flatMap((r, i) =>
		matchesEverything(r)
			? []
			: [
					{
						id: `rule:${i}`,
						section: 'files' as const,
						text: `Rule ${i + 1}: ${describeRule(r)}`,
						reset: (x) => ({ ...x, artifactRules: x.artifactRules.toSpliced(i, 1) })
					}
				]
	);
	const other: Change[] = otherFilesRule(c)
		? [
				{
					id: 'otherFiles',
					section: 'files',
					text: `All other files: ${describeEffect({ ...emptyRule(), ...c.otherFiles })}`,
					reset: (x) => ({ ...x, otherFiles: DEFAULTS.otherFiles })
				}
			]
		: [];
	const settings: Change[] = Object.entries(c.pluginParams).flatMap(([plugin, params]) =>
		Object.entries(params).map(([name, value]) => ({
			id: `${plugin}.${name}`,
			section: 'plugins' as const,
			plugin,
			text: `${plugin} ${parameterLabel(name).toLowerCase()}: ${valueText({ kind: 'text', placeholder: '' }, value)}`,
			reset: (x) => setPluginParam(x, plugin, name, undefined)
		}))
	);
	return [
		...target,
		...own('environment'),
		...off('guest', runs(c) && c.target ? c.excludedGuest : []),
		...off('host', c.excludedHost),
		...settings,
		...own('files'),
		...rules,
		...other,
		...own('analysis'),
		...own('details')
	];
}

export interface Preset {
	id: string;
	label: string;
	config: SubmissionConfig;
}

export const PRESETS: Preset[] = [
	{ id: 'automatic', label: 'Automatic', config: DEFAULTS },
	{ id: 'static', label: 'Static only', config: { ...DEFAULTS, detonate: 'never' } },
	{
		id: 'thorough',
		label: 'Thorough',
		config: {
			...DEFAULTS,
			deepScan: true,
			otherFiles: { action: 'plugin', detonate: 'profile' }
		}
	}
];

const DETONATE_TEXT: Record<ArtifactRuleConfig['detonate'], string> = {
	auto: '',
	profile: 'run when a profile matches',
	submission: 'run with submission settings',
	never: 'never run'
};

/** A rule in a few words, for example `*.png → discard` or `Memory dump → analyze with yara`. */
export function describeRule(r: ArtifactRuleConfig): string {
	return `${describeConditions(r)} → ${describeEffect(r)}`;
}

/** What a rule does with its files in a few words, for example `analyze with yara`. */
function describeEffect(r: ArtifactRuleConfig): string {
	const analysed = analysesMatches(r);
	const does = [
		r.action === 'plugin' ? '' : r.action,
		analysed && r.plugins !== null ? `with ${r.plugins.join(', ') || 'no plugin'}` : '',
		analysed && r.excludedPlugins.length > 0 ? `without ${r.excludedPlugins.join(', ')}` : '',
		analysed ? DETONATE_TEXT[r.detonate] : ''
	]
		.filter(Boolean)
		.join(' ');
	return does || 'plugin decides';
}

/** The preset the options equal, or null when they are the user's own mix. */
export function activePreset(c: SubmissionConfig): Preset | null {
	return PRESETS.find((p) => same(p.config, c)) ?? null;
}

/** Every plugin setting the server lists. */
export function allPluginOptions(plugins: AvailablePlugins): Option[] {
	return [...plugins.guest, ...plugins.host].flatMap((p) => pluginOptions(p.name, p.parameters));
}
