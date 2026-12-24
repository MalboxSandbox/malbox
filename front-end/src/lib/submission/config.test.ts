import { describe, expect, it } from 'vitest';
import {
	defaultConfig,
	parseEnv,
	toSubmissionFields,
	toSubmissionParams,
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

	it('never combines picked members with settings the server rejects them with', () => {
		const pick = ['*.exe'];
		expect(toSubmissionParams(config({ pick })).detonation).toEqual({ pick });
		expect(toSubmissionParams(config({ pick, detonateChildren: 'none' }))).toEqual({
			detonate_children: 'none'
		});
		expect(toSubmissionParams(config({ pick, detonate: 'never' }))).toEqual({ detonate: 'never' });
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
