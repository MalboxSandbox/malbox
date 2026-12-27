import { describe, expect, it } from 'vitest';
import type { PluginParameter } from '#lib/api/types.ts';
import { defaultConfig, emptyRule, type MachineTarget, type SubmissionConfig } from './config.ts';
import {
	OPTIONS,
	PRESETS,
	activePreset,
	changes,
	findOptions,
	pluginOptions,
	setPluginEnabled
} from './options.ts';

const TARGET: MachineTarget = {
	label: 'win10-01 · cape',
	platform: 'windows',
	machineId: 3,
	snapshotId: 's',
	guestPlugins: ['cape-monitor', 'rustinel']
};
const CAPE: Record<string, PluginParameter> = {
	aux_screenshots: {
		type: 'bool',
		default: true,
		description: 'CAPE auxiliary module: screenshots'
	},
	cape_options: { type: 'list', default: [], description: null },
	scan_interval_secs: { type: 'int', default: 15, description: 'Seconds between scans' }
};
const byId = (id: string) => {
	const found = OPTIONS.find((o) => o.id === id);
	if (!found) throw new Error(`no option ${id}`);
	return found;
};
const texts = (c: SubmissionConfig) => changes(c).map((x) => x.text);

describe('options', () => {
	it('starts unchanged, and reads back what it writes', () => {
		const c = defaultConfig();
		for (const o of OPTIONS) {
			expect(o.changed(c), o.id).toBe(false);
			expect(o.set(c, o.get(c)), o.id).toEqual(c);
			if (o.control.kind === 'select' || o.control.kind === 'segments') {
				for (const choice of o.control.choices)
					expect(o.get(o.set(c, choice.value)), o.id).toBe(choice.value);
			}
		}
	});

	it('hides what has no effect', () => {
		const c = defaultConfig();
		expect(byId('timeout').applies(c)).toBe(false);
		expect(byId('timeout').applies({ ...c, target: TARGET })).toBe(true);
		expect(byId('packageFunction').applies(c)).toBe(false);
		expect(byId('packageFunction').applies({ ...c, package: 'dll' })).toBe(true);
		expect(byId('args').applies({ ...c, detonate: 'never' })).toBe(false);
	});
});

describe('pluginOptions', () => {
	const [screenshots, options, interval] = pluginOptions('cape-monitor', CAPE);

	it('derives a control and a label from the declared parameter', () => {
		expect(screenshots.control.kind).toBe('switch');
		expect(options.control.kind).toBe('list');
		expect(interval.control.kind).toBe('number');
		expect(interval.label).toBe('Scan interval secs');
	});

	it('stores only values that differ from the default', () => {
		const off = screenshots.set(defaultConfig(), false);
		expect(off.pluginParams).toEqual({ 'cape-monitor': { aux_screenshots: false } });
		expect(screenshots.set(off, true)).toEqual(defaultConfig());
		expect(options.set(defaultConfig(), []).pluginParams).toEqual({});
		expect(screenshots.reset(off)).toEqual(defaultConfig());
	});

	it('takes a plugin without settings', () => {
		expect(pluginOptions('rustinel', undefined)).toEqual([]);
	});
});

describe('findOptions', () => {
	const all = [...OPTIONS, ...pluginOptions('cape-monitor', CAPE)];
	const ids = (q: string) => findOptions(all, q).map((o) => o.id);

	it('matches labels, descriptions, plugins and parameter names', () => {
		expect(ids('PASSWORD')).toEqual(['passwords']);
		expect(ids('cape scans')).toEqual(['cape-monitor.scan_interval_secs']);
		expect(ids('aux_screen')).toEqual(['cape-monitor.aux_screenshots']);
		expect(ids('launch').length).toBe(5);
	});

	it('finds nothing for a blank or unknown query', () => {
		expect(ids('  ')).toEqual([]);
		expect(ids('zzz')).toEqual([]);
	});
});

describe('changes', () => {
	it('describes every change, and undoes each on its own', () => {
		let c: SubmissionConfig = {
			...defaultConfig(),
			target: TARGET,
			timeout: 600,
			args: ['--silent'],
			excludedGuest: ['rustinel'],
			excludedHost: ['behaviour-detector'],
			pluginParams: { 'cape-monitor': { aux_screenshots: false } },
			detonateAlone: true,
			visibility: 'instance'
		};
		expect(texts(c)).toEqual([
			'Machine: win10-01 · cape',
			'Time limit: 10 min',
			'Arguments: --silent',
			'rustinel: off',
			'behaviour-detector: off',
			'cape-monitor aux screenshots: off',
			'Copy neighbouring files: off',
			'Visibility: Instance'
		]);
		for (const change of changes(c).reverse()) c = change.reset(c);
		expect(c).toEqual(defaultConfig());
	});

	it('lists each artifact rule, and removes one on its own', () => {
		const discard = { ...emptyRule(), name: ['*.png'], action: 'discard' as const };
		const dump = {
			...emptyRule(),
			relation: ['memdump' as const],
			action: 'analyze' as const,
			plugins: ['yara']
		};
		const small = { ...emptyRule(), maxSize: 2048, detonate: 'never' as const };
		const c = { ...defaultConfig(), artifactRules: [discard, dump, small, emptyRule()] };
		expect(texts(c)).toEqual([
			'Rule 1: *.png → discard',
			'Rule 2: Memory dump → analyze with yara',
			'Rule 3: up to 2 KB → never run'
		]);
		const second = changes(c).find((x) => x.id === 'rule:1');
		expect(second?.reset(c).artifactRules).toEqual([discard, small, emptyRule()]);
	});

	it('lists what happens to files no rule matches when it changes something', () => {
		const store = {
			...defaultConfig(),
			otherFiles: { action: 'store' as const, detonate: 'auto' as const }
		};
		expect(texts(store)).toEqual(['All other files: store']);
		expect(changes(store)[0].reset(store)).toEqual(defaultConfig());
		const neverRun = { action: 'plugin' as const, detonate: 'never' as const };
		expect(texts({ ...defaultConfig(), detonate: 'never', otherFiles: neverRun })).toEqual([
			'Run the sample: Never'
		]);
	});

	it('leaves out settings that have no effect', () => {
		expect(texts({ ...defaultConfig(), timeout: 600, excludedGuest: ['rustinel'] })).toEqual([]);
		expect(texts({ ...defaultConfig(), detonate: 'never', target: TARGET, args: ['x'] })).toEqual([
			'Run the sample: Never'
		]);
	});
});

describe('presets', () => {
	it('recognises a preset, and a mix of one’s own', () => {
		for (const p of PRESETS) expect(activePreset(p.config)).toBe(p);
		expect(activePreset({ ...defaultConfig(), tags: ['x'] })).toBeNull();
	});
});

describe('setPluginEnabled', () => {
	it('switches a plugin off and on', () => {
		const off = setPluginEnabled(defaultConfig(), 'host', 'a', false);
		expect(off.excludedHost).toEqual(['a']);
		expect(setPluginEnabled(off, 'host', 'a', false).excludedHost).toEqual(['a']);
		expect(setPluginEnabled(off, 'host', 'a', true)).toEqual(defaultConfig());
	});
});
