import type { FetchLike } from '#lib/api/client.ts';
import { listMachines, listSnapshots } from '#lib/api/machines.ts';
import { listAvailablePlugins } from '#lib/api/plugins.ts';
import type { AvailablePlugins, Machine, Platform, Snapshot } from '#lib/api/types.ts';
import type { MachineTarget } from './config.ts';

const PLATFORMS: { id: Platform; label: string }[] = [
	{ id: 'windows', label: 'Windows' },
	{ id: 'linux', label: 'Linux' }
];

/** What the options dialog offers from the server. */
export interface SubmissionCatalog {
	plugins: AvailablePlugins;
	targets: MachineTarget[];
}

function guestPlugins(snapshot: Snapshot): string[] {
	const names = snapshot.guest_plugins;
	return Array.isArray(names) ? names.filter((n) => typeof n === 'string') : [];
}

/** "Any" per platform with machines, then each snapshot; machines without one cannot run a sample. */
export function machineTargets(machines: Machine[], snapshots: Snapshot[]): MachineTarget[] {
	return PLATFORMS.flatMap(({ id, label }) => {
		const own = machines.filter((m) => m.platform === id && m.id !== null);
		if (own.length === 0) return [];
		const pinned = own.flatMap((m) =>
			snapshots
				.filter((s) => s.machine_id === m.id)
				.map((s) => ({
					label: `${m.name} · ${s.name}`,
					platform: id,
					machineId: m.id,
					snapshotId: s.id,
					guestPlugins: guestPlugins(s)
				}))
		);
		const any = { machineId: null, snapshotId: null, guestPlugins: [] };
		return [{ label: `Any ${label} machine`, platform: id, ...any }, ...pinned];
	});
}

/** Loads the lists; one that cannot be read is left empty. */
export async function loadCatalog(fetchFn: FetchLike): Promise<SubmissionCatalog> {
	const [plugins, machines] = await Promise.all([
		listAvailablePlugins(fetchFn).catch(() => ({ host: [], guest: [] })),
		listMachines(fetchFn).catch(() => [])
	]);
	const ids = machines.flatMap((m) => (m.id === null ? [] : [m.id]));
	const snapshots = await Promise.all(ids.map((id) => listSnapshots(fetchFn, id).catch(() => [])));
	return { plugins, targets: machineTargets(machines, snapshots.flat()) };
}
