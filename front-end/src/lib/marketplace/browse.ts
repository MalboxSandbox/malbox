import type {
	InstalledPluginState,
	InstallPluginRequest,
	MarketplacePlugin,
	MarketplacePluginDetail,
	MarketplaceRelease,
	Plugin,
	PluginType
} from '#lib/api/types.ts';

/** What a plugin does, in one word, from its registry categories. */
export type PluginKind =
	| 'detection'
	| 'intel'
	| 'config'
	| 'metadata'
	| 'static'
	| 'signatures'
	| 'unpacking'
	| 'dynamic'
	| 'other';

/** The first kind a plugin has a category for names it: the most telling ones come first. */
const KINDS: readonly { id: PluginKind; label: string }[] = [
	{ id: 'detection', label: 'Detection' },
	{ id: 'intel', label: 'Threat intel' },
	{ id: 'config', label: 'Config extraction' },
	{ id: 'metadata', label: 'Metadata' },
	{ id: 'static', label: 'Static' },
	{ id: 'signatures', label: 'Signatures' },
	{ id: 'unpacking', label: 'Unpacking' },
	{ id: 'dynamic', label: 'Telemetry' }
];

/** One row of the marketplace: a registry's plugin, or one installed from elsewhere. */
export interface Entry {
	/** `registry/name`, or just the name outside a registry. */
	key: string;
	name: string;
	description: string;
	/** `null` until an install from a repository tells. */
	type: PluginType | null;
	kind: PluginKind;
	kindLabel: string;
	/** The registry's record; `null` for a plugin no registry lists. */
	listed: MarketplacePlugin | null;
	/** The plugin as the daemon runs it; `null` when it does not. */
	loaded: Plugin | null;
	installed: boolean;
	updatable: boolean;
	/** The version in use, else the one an install picks; `null` without either. */
	version: string | null;
	words: string;
}

export const entryKey = (registry: string, name: string) => `${registry}/${name}`;

function kindOf(categories: readonly string[]): { id: PluginKind; label: string } {
	return KINDS.find((k) => categories.includes(k.id)) ?? { id: 'other', label: 'Plugin' };
}

/** A commit is shown shortened; any other version as it is. */
export function shortVersion(version: string): string {
	return /^[0-9a-f]{40}$/i.test(version) ? version.slice(0, 7) : version;
}

/**
 * The registries' plugins together with the installed ones no registry
 * accounts for (from a local folder or a repository), by name.
 */
export function mergeEntries(
	listed: readonly MarketplacePlugin[],
	loaded: readonly Plugin[]
): Entry[] {
	const running = new Map(loaded.map((p) => [p.name, p]));
	const installed = new Set(listed.filter((p) => p.installed).map((p) => p.name));
	const entries = listed.map((p): Entry => {
		const kind = kindOf(p.categories);
		const version = p.installed?.version ?? p.latest?.version ?? null;
		return {
			key: entryKey(p.registry, p.name),
			name: p.name,
			description: p.description,
			type: p.plugin_type,
			kind: kind.id,
			kindLabel: kind.label,
			listed: p,
			loaded: p.installed ? (running.get(p.name) ?? null) : null,
			installed: p.installed !== null,
			updatable: p.update_available,
			version: version && shortVersion(version),
			words: [p.name, p.description, kind.label, ...p.categories, ...p.keywords, ...p.authors]
				.join('\n')
				.toLowerCase()
		};
	});
	for (const p of loaded) {
		if (installed.has(p.name)) continue;
		entries.push({
			key: p.name,
			name: p.name,
			description: p.description ?? '',
			type: p.plugin_type,
			kind: 'other',
			kindLabel: 'Not in a registry',
			listed: null,
			loaded: p,
			installed: true,
			updatable: false,
			version: shortVersion(p.version),
			words: `${p.name}\n${p.description ?? ''}`.toLowerCase()
		});
	}
	return entries.sort((a, b) => a.name.localeCompare(b.name) || a.key.localeCompare(b.key));
}

/** A plugin being installed from a repository or path, before the daemon runs it. */
export function pendingEntry(name: string): Entry {
	return {
		key: name,
		name,
		description: '',
		type: null,
		kind: 'other',
		kindLabel: 'Not in a registry',
		listed: null,
		loaded: null,
		installed: false,
		updatable: false,
		version: null,
		words: name.toLowerCase()
	};
}

/** Whether every word of `query` appears somewhere in the entry. */
export function matches(entry: Entry, query: string): boolean {
	return query
		.toLowerCase()
		.split(/\s+/)
		.every((word) => entry.words.includes(word));
}

export type EntryChip = PluginType | 'community';

export function inChip(entry: Entry, chip: EntryChip | ''): boolean {
	if (chip === '') return true;
	if (chip === 'community') return entry.listed !== null && !entry.listed.official;
	return entry.type === chip;
}

export interface EntryGroup {
	id: 'busy' | 'updates' | 'available' | 'installed';
	label: string;
	entries: Entry[];
}

/** The entries by what can be done with them; empty groups are left out. */
export function groupEntries(
	entries: readonly Entry[],
	busy: (entry: Entry) => boolean
): EntryGroup[] {
	const groups: EntryGroup[] = [
		{ id: 'busy', label: 'In progress', entries: [] },
		{ id: 'updates', label: 'Updates', entries: [] },
		{ id: 'available', label: 'Available', entries: [] },
		{ id: 'installed', label: 'Installed', entries: [] }
	];
	for (const e of entries) {
		groups[busy(e) ? 0 : e.updatable ? 1 : e.installed ? 3 : 2].entries.push(e);
	}
	return groups.filter((g) => g.entries.length > 0);
}

const TARGET: Record<string, string> = {
	any: 'any system',
	'linux-x64': 'Linux x64',
	'windows-x64': 'Windows x64'
};
export function targetsLabel(targets: readonly string[]): string {
	return targets.map((t) => TARGET[t] ?? t).join(', ');
}

/** What an install tracks and how it was made, e.g. `Branch main, built from source`. */
export function installedLabel(state: InstalledPluginState): string {
	const pin = state.pin === 'local' ? 'Local folder' : state.pin;
	const from = pin.charAt(0).toUpperCase() + pin.slice(1);
	return `${/^V\d/.test(from) ? pin.slice(1) : from}, ${state.method === 'prebuilt' ? 'prebuilt' : 'built from source'}`;
}

/** The release an install picks by default: the latest one this daemon supports. */
export function defaultRelease(detail: MarketplacePluginDetail): string {
	const latest = detail.plugin.latest;
	if (latest && latest.compatible && latest.yanked === null) return latest.version;
	return (
		detail.releases.find((r) => r.compatible && r.yanked === null)?.version ??
		detail.releases.find((r) => r.yanked === null)?.version ??
		''
	);
}

/** Branch a plugin without a release is built from unless another is chosen. */
export const DEFAULT_BRANCH = 'main';

export interface InstallPlan {
	/** What pressing Install sends; `null` when the options have to be seen first. */
	request: InstallPluginRequest | null;
	/** What to know before pressing it. */
	note: string | null;
	warning: boolean;
}

/** What Install does for a registry plugin that is not installed. */
export function installPlan(plugin: MarketplacePlugin): InstallPlan {
	const base = { plugin: plugin.name, registry: plugin.registry };
	const release: MarketplaceRelease | null = plugin.latest;
	if (!release) {
		return {
			request: { ...base, branch: DEFAULT_BRANCH, strategy: 'source' },
			note: `No release yet. Builds branch ${DEFAULT_BRANCH} on the daemon host.`,
			warning: false
		};
	}
	if (!release.compatible) {
		return {
			request: null,
			note: `Needs plugin API ${release.api}, which this daemon does not support.`,
			warning: true
		};
	}
	if (release.provenance === 'none') {
		return {
			request: null,
			note: 'Unverified build: nothing ties its archives to the sources.',
			warning: true
		};
	}
	return {
		request: { ...base, release: release.version, strategy: 'auto' },
		note: release.installable
			? null
			: 'No prebuilt archive for this host. Builds from source on the daemon host.',
		warning: false
	};
}
