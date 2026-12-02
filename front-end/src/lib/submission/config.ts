import type { ChildDetonation, Platform, SubmissionParams } from '#lib/api/types.ts';

/** The archive extractor's name; its `continue_after_extract` parameter is only sent when it is installed. */
export const ARCHIVE_EXTRACTOR = 'host-archive-extractor';

export interface SubmissionConfig {
	timeout: number | null;
	platform: Platform | null;
	tags: string[];
	plugins: string[];
	machineId: number | null;
	snapshotId: string | null;
	priority: number;
	vmMode: 'windows' | 'linux' | 'no-vm';
	deepScan: boolean;
	ignoreCache: boolean;
	detonateChildren: ChildDetonation;
	maxDetonations: number;
	passwords: string[];
	pick: string[];
	detonateAlone: boolean;
	continueAfterExtract: boolean;
}

export function defaultConfig(): SubmissionConfig {
	return {
		timeout: null,
		platform: null,
		tags: [],
		plugins: [],
		machineId: null,
		snapshotId: null,
		priority: 2,
		vmMode: 'windows',
		deepScan: false,
		ignoreCache: false,
		detonateChildren: 'extracted',
		maxDetonations: 3,
		passwords: [],
		pick: [],
		detonateAlone: false,
		continueAfterExtract: false
	};
}

/**
 * The `params` object of a submission. `hostPlugins` are the installed host
 * plugin names: the back-end rejects parameters for unknown plugins.
 */
export function toSubmissionParams(c: SubmissionConfig, hostPlugins: string[]): SubmissionParams {
	return {
		detonate: c.vmMode === 'no-vm' ? 'never' : 'auto',
		detonate_children: c.detonateChildren,
		max_detonations: c.maxDetonations,
		deep_scan: c.deepScan,
		ignore_cache: c.ignoreCache,
		...(c.passwords.length > 0 && { initial_data: { passwords: c.passwords } }),
		...(c.pick.length > 0 && { detonation: { pick: c.pick } }),
		...(c.detonateAlone && { detonate_alone: true }),
		...(c.continueAfterExtract &&
			hostPlugins.includes(ARCHIVE_EXTRACTOR) && {
				plugin_params: { [ARCHIVE_EXTRACTOR]: { continue_after_extract: true } }
			})
	};
}
