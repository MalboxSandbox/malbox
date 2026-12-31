import { describe, expect, it } from 'vitest';
import type { MarketplacePlugin, MarketplaceRelease, Plugin } from '#lib/api/types.ts';
import {
	defaultRelease,
	groupEntries,
	inChip,
	installedLabel,
	installPlan,
	matches,
	mergeEntries,
	shortVersion,
	targetsLabel
} from './browse.ts';

const release = (over: Partial<MarketplaceRelease> = {}): MarketplaceRelease => ({
	version: '0.1.0',
	api: '3.3',
	runtime: 'native',
	provenance: 'malbox-release-workflow',
	yanked: null,
	compatible: true,
	targets: ['linux-x64'],
	installable: true,
	capabilities: null,
	...over
});
const listed = (name: string, over: Partial<MarketplacePlugin> = {}): MarketplacePlugin => ({
	registry: 'official',
	name,
	description: `${name} description`,
	plugin_type: 'host',
	official: true,
	authors: ['Malbox Team'],
	license: 'MIT',
	categories: ['analysis'],
	keywords: [],
	homepage: null,
	repository: 'MalboxSandbox/malbox-official-plugins',
	latest: null,
	installed: null,
	update_available: false,
	...over
});
const loaded = (name: string, over: Partial<Plugin> = {}): Plugin => ({
	name,
	version: '0.2.0',
	description: null,
	plugin_type: 'host',
	state: 'persistent',
	execution: 'parallel',
	binary_path: '',
	plugin_dir: '',
	api: '3.6',
	...over
});
const onMain = {
	version: 'main',
	pin: 'branch main',
	source: 'registry' as const,
	registry: 'official',
	method: 'source' as const
};

describe('mergeEntries', () => {
	it('adds installed plugins no registry accounts for, sorted by name', () => {
		const entries = mergeEntries(
			[listed('yara'), listed('cape', { installed: onMain })],
			[loaded('cape'), loaded('extractor')]
		);
		expect(entries.map((e) => [e.key, e.installed, e.version])).toEqual([
			['official/cape', true, 'main'],
			['extractor', true, '0.2.0'],
			['official/yara', false, null]
		]);
		expect(entries[0].loaded?.api).toBe('3.6');
		expect(entries[1].listed).toBeNull();
	});

	it('keeps a listed plugin available beside a copy installed by hand', () => {
		const entries = mergeEntries([listed('yara')], [loaded('yara')]);
		expect(entries.map((e) => [e.key, e.installed])).toEqual([
			['official/yara', false],
			['yara', true]
		]);
	});

	it('keeps same-named plugins of two registries apart', () => {
		const entries = mergeEntries([listed('yara'), listed('yara', { registry: 'acme' })], []);
		expect(entries.map((e) => e.key)).toEqual(['acme/yara', 'official/yara']);
	});

	it('names the kind by the most telling category', () => {
		const [a, b] = mergeEntries(
			[listed('a', { categories: ['analysis', 'dynamic', 'detection'] }), listed('b')],
			[]
		);
		expect([a.kindLabel, b.kindLabel]).toEqual(['Detection', 'Plugin']);
	});
});

describe('filters and groups', () => {
	const entries = mergeEntries(
		[
			listed('tools', { keywords: ['capa', 'floss'], installed: onMain }),
			listed('agent', { plugin_type: 'guest', official: false }),
			listed('old', { installed: onMain, update_available: true })
		],
		[]
	);

	it('matches every word, in keywords too', () => {
		expect(entries.filter((e) => matches(e, 'CAPA tools')).map((e) => e.name)).toEqual(['tools']);
		expect(entries.filter((e) => matches(e, 'capa agent'))).toEqual([]);
		expect(entries.filter((e) => matches(e, ''))).toHaveLength(3);
	});

	it('narrows to a type or to community plugins', () => {
		expect(entries.filter((e) => inChip(e, 'guest')).map((e) => e.name)).toEqual(['agent']);
		expect(entries.filter((e) => inChip(e, 'community')).map((e) => e.name)).toEqual(['agent']);
	});

	it('groups by what can be done and leaves empty groups out', () => {
		const names = (busy: string[]) =>
			groupEntries(entries, (e) => busy.includes(e.name)).map((g) => [
				g.id,
				g.entries.map((e) => e.name)
			]);
		expect(names([])).toEqual([
			['updates', ['old']],
			['available', ['agent']],
			['installed', ['tools']]
		]);
		expect(names(['agent'])).toEqual([
			['busy', ['agent']],
			['updates', ['old']],
			['installed', ['tools']]
		]);
	});
});

describe('labels', () => {
	it('says what an install tracks and how it was made', () => {
		expect(installedLabel(onMain)).toBe('Branch main, built from source');
		expect(installedLabel({ ...onMain, pin: 'v0.1.0', method: 'prebuilt' })).toBe(
			'0.1.0, prebuilt'
		);
		expect(installedLabel({ ...onMain, pin: 'local', source: 'local' })).toBe(
			'Local folder, built from source'
		);
	});

	it('shortens commits only', () => {
		expect(shortVersion('a61da593a41785151cbc34506a5b34ace470b42a')).toBe('a61da59');
		expect(shortVersion('main')).toBe('main');
	});

	it('names targets', () => {
		expect(targetsLabel(['linux-x64', 'windows-x64', 'mac'])).toBe('Linux x64, Windows x64, mac');
	});
});

describe('installPlan', () => {
	it('installs a verified, compatible release', () => {
		expect(installPlan(listed('p', { latest: release() }))).toEqual({
			request: { plugin: 'p', registry: 'official', release: '0.1.0', strategy: 'auto' },
			note: null,
			warning: false
		});
	});

	it('builds the default branch without a release, and says so', () => {
		const plan = installPlan(listed('p'));
		expect(plan.request).toEqual({
			plugin: 'p',
			registry: 'official',
			branch: 'main',
			strategy: 'source'
		});
		expect(plan.note).toContain('branch main');
	});

	it('says when a release has to be built here', () => {
		const plan = installPlan(listed('p', { latest: release({ installable: false }) }));
		expect(plan.request).not.toBeNull();
		expect(plan.note).toContain('from source');
	});

	it('never installs an incompatible or unverified release in one press', () => {
		for (const over of [{ compatible: false }, { provenance: 'none' as const }]) {
			const plan = installPlan(listed('p', { latest: release(over) }));
			expect(plan.request).toBeNull();
			expect(plan.warning).toBe(true);
		}
	});
});

describe('defaultRelease', () => {
	it('prefers a compatible release over the newest one', () => {
		const newest = release({ version: '0.3.0', compatible: false });
		const yanked = release({ version: '0.2.0', yanked: 'broken' });
		const detail = {
			plugin: listed('p', { latest: newest }),
			releases: [newest, yanked, release()],
			requires: []
		};
		expect(defaultRelease(detail)).toBe('0.1.0');
		expect(defaultRelease({ ...detail, releases: [yanked] })).toBe('');
	});
});
