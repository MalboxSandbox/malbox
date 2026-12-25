import { describe, expect, it } from 'vitest';
import {
	defaultConfig,
	emptyRule,
	parseEnv,
	toArtifactRule,
	toSubmissionFields,
	toSubmissionParams,
	withOnlyMatching,
	type MachineTarget,
	type SubmissionConfig
} from './config.ts';

const CAPE: MachineTarget = {
	label: 'win10-01 · cape',
	platform: 'windows',
	machineId: 3,
	snapshotId: 'c0888e9c',
	guestPlugins: ['cape-monitor', 'rustinel']
};

const config = (over: Partial<SubmissionConfig>): SubmissionConfig => ({
	...defaultConfig(),
	...over
});

describe('toSubmissionFields', () => {
	it('leaves every choice to the server by default', () => {
		expect(toSubmissionFields(defaultConfig())).toEqual({ priority: 2 });
	});

	it('names the machine, its snapshot and the time limit once a machine is picked', () => {
		expect(toSubmissionFields(config({ target: CAPE, timeout: 600 }))).toEqual({
			priority: 2,
			platform: 'windows',
			machine_id: 3,
			snapshot_id: 'c0888e9c',
			timeout: 600
		});
	});

	it('sends only the platform for any machine of it', () => {
		const any = { ...CAPE, machineId: null, snapshotId: null, guestPlugins: [] };
		expect(toSubmissionFields(config({ target: any }))).toEqual({
			priority: 2,
			platform: 'windows'
		});
	});

	it('does not send a time limit the detonation profile would override', () => {
		expect(toSubmissionFields(config({ timeout: 600 }))).not.toHaveProperty('timeout');
	});

	it('turns guest plugins off by naming the others, and host plugins by excluding them', () => {
		const fields = toSubmissionFields(
			config({
				target: CAPE,
				excludedGuest: ['rustinel'],
				excludedHost: ['behaviour-detector', 'x']
			})
		);
		expect(fields.plugins).toBe('cape-monitor');
		expect(fields.excluded_plugins).toBe('behaviour-detector,x');
	});

	it('drops the machine when the sample never runs', () => {
		expect(
			toSubmissionFields(config({ detonate: 'never', target: CAPE, excludedGuest: ['rustinel'] }))
		).toEqual({ priority: 2, params: { detonate: 'never' } });
	});

	it('sends tags and visibility', () => {
		expect(toSubmissionFields(config({ tags: ['a', 'b'], visibility: 'instance' }))).toMatchObject({
			tags: 'a,b',
			visibility: 'instance'
		});
	});
});

describe('toSubmissionParams', () => {
	it('omits everything left at its default', () => {
		expect(toSubmissionParams(defaultConfig())).toEqual({});
	});

	it('sends launch settings', () => {
		const params = toSubmissionParams(
			config({
				package: 'dll',
				packageFunction: ' Run ',
				args: ['a,b', '--x'],
				cwd: 'bin',
				env: ['A=1=2', 'broken']
			})
		);
		expect(params.detonation).toEqual({
			package: 'dll',
			package_params: { function: 'Run' },
			args: ['a,b', '--x'],
			cwd: 'bin',
			env: { A: '1=2' }
		});
	});

	it('sends the function only to the package that takes it', () => {
		expect(toSubmissionParams(config({ package: 'exe', packageFunction: 'Run' }))).toEqual({
			detonation: { package: 'exe' }
		});
	});

	it('sends artifact rules only when there are some', () => {
		expect(toSubmissionParams(defaultConfig())).toEqual({});
		const discard = { ...emptyRule(), name: ['*.png'], action: 'discard' as const };
		expect(toSubmissionParams(config({ artifactRules: [discard] }))).toEqual({
			artifact_rules: [{ match: { name: ['*.png'] }, action: 'discard' }]
		});
	});

	it('sends plugin settings, passwords and limits', () => {
		expect(
			toSubmissionParams(
				config({
					passwords: ['infected'],
					pluginParams: { 'cape-monitor': { aux_dns_etw: true } },
					maxDetonations: 1,
					deadline: 900,
					detonateAlone: true,
					deepScan: true,
					ignoreCache: true,
					ignoreSize: true
				})
			)
		).toEqual({
			max_detonations: 1,
			detonate_alone: true,
			deep_scan: true,
			ignore_cache: true,
			ignore_size: true,
			deadline_secs: 900,
			initial_data: { passwords: ['infected'] },
			plugin_params: { 'cape-monitor': { aux_dns_etw: true } }
		});
	});
});

describe('toArtifactRule', () => {
	it('leaves out defaults, and detonation when the sample never runs', () => {
		expect(toArtifactRule(emptyRule(), true)).toEqual({ match: {} });
		const rule = {
			...emptyRule(),
			relation: ['memdump' as const],
			maxDepth: 2,
			requested: false,
			action: 'analyze' as const,
			detonate: 'submission' as const,
			plugins: ['yara']
		};
		const match = { relation: ['memdump'], max_depth: 2, requested: false };
		expect(toArtifactRule(rule, true)).toEqual({
			match,
			action: 'analyze',
			detonate: 'submission',
			plugins: ['yara']
		});
		expect(toArtifactRule(rule, false)).toEqual({ match, action: 'analyze', plugins: ['yara'] });
	});

	it('drops what only applies to analysed files from a discard rule', () => {
		const rule = { ...emptyRule(), action: 'discard' as const, detonate: 'never' as const };
		expect(toArtifactRule({ ...rule, plugins: ['yara'] }, true)).toEqual({
			match: {},
			action: 'discard'
		});
	});
});

describe('withOnlyMatching', () => {
	const neverRule = { ...emptyRule(), detonate: 'never' as const };
	const picked = { ...emptyRule(), name: ['*.exe'], detonate: 'submission' as const };

	it('adds a rule for the globs and one catch-all after it', () => {
		const discard = { ...emptyRule(), name: ['*.png'], action: 'discard' as const };
		expect(withOnlyMatching([discard], ['*.exe'])).toEqual([discard, picked, neverRule]);
	});

	it('keeps a single catch-all when one ends the list already', () => {
		const once = withOnlyMatching([], ['*.exe']);
		const dll = { ...picked, name: ['*.dll'] };
		expect(withOnlyMatching(once, ['*.dll'])).toEqual([picked, dll, neverRule]);
	});
});

describe('parseEnv', () => {
	it('splits at the first equals sign', () => {
		expect(parseEnv('PATH=C:\\a=b')).toEqual(['PATH', 'C:\\a=b']);
		expect(parseEnv('EMPTY=')).toEqual(['EMPTY', '']);
	});

	it('refuses an entry without a name', () => {
		expect(parseEnv('PATH')).toBeNull();
		expect(parseEnv('=x')).toBeNull();
	});
});
