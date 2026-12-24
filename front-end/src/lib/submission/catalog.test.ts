import { describe, expect, it } from 'vitest';
import type { Machine, Snapshot } from '#lib/api/types.ts';
import { loadCatalog, machineTargets } from './catalog.ts';

const machine = (id: number, name: string, platform: string) =>
	({ id, name, platform }) as unknown as Machine;
const snapshot = (id: string, machine_id: number, name: string, guest_plugins: unknown) =>
	({ id, machine_id, name, guest_plugins }) as unknown as Snapshot;

describe('machineTargets', () => {
	it('offers any machine of a platform, then each snapshot', () => {
		const targets = machineTargets(
			[machine(1, 'deb', 'linux'), machine(2, 'win10', 'windows')],
			[snapshot('a', 2, 'cape', ['cape-monitor']), snapshot('b', 2, 'light', null)]
		);
		expect(targets.map((t) => t.label)).toEqual([
			'Any Windows machine',
			'win10 · cape',
			'win10 · light',
			'Any Linux machine'
		]);
		expect(targets[1]).toMatchObject({
			machineId: 2,
			snapshotId: 'a',
			guestPlugins: ['cape-monitor']
		});
		expect(targets[2].guestPlugins).toEqual([]);
	});

	it('offers nothing without machines', () => {
		expect(machineTargets([], [])).toEqual([]);
	});
});

describe('loadCatalog', () => {
	it('keeps what loads when something fails', async () => {
		const fetchFn = (async (url: string) => {
			if (String(url).includes('/snapshots')) return new Response('{}', { status: 500 });
			if (String(url).includes('/machines'))
				return Response.json([{ id: 1, name: 'deb', platform: 'linux' }]);
			return new Response('{}', { status: 403 });
		}) as unknown as typeof fetch;
		const catalog = await loadCatalog(fetchFn);
		expect(catalog.plugins).toEqual({ host: [], guest: [] });
		expect(catalog.targets.map((t) => t.label)).toEqual(['Any Linux machine']);
	});
});
