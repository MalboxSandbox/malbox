import { describe, expect, it, vi } from 'vitest';
import type { Section } from '#lib/api/types.ts';
import { SectionLoader } from './sectionLoader.svelte.ts';

describe('SectionLoader', () => {
	it('batches sections requested together into one request per plugin', async () => {
		vi.useFakeTimers();
		const calls: [string, string[]][] = [];
		const loader = new SectionLoader(async (plugin, ids) => {
			calls.push([plugin, ids]);
			return ids.filter((id) => id !== 'gone').map((id): Section => ({ id, title: id }));
		});
		loader.request('pe', 'imports');
		loader.request('pe', 'headers');
		loader.request('pe', 'imports');
		loader.request('pe', 'gone');
		loader.request('capa', 'matches');
		await vi.runAllTimersAsync();
		vi.useRealTimers();

		expect(calls).toEqual([
			['pe', ['imports', 'headers', 'gone']],
			['capa', ['matches']]
		]);
		expect(loader.get('pe', 'headers')).toEqual({
			section: { id: 'headers', title: 'headers' },
			error: null
		});
		expect(loader.get('pe', 'gone')).toEqual({ section: null, error: 'missing from the report' });
	});

	it('loads a section again after a failed request, not after a good one', async () => {
		vi.useFakeTimers();
		let fail = true;
		const fetch = vi.fn(async (_plugin: string, ids: string[]) => {
			if (fail) throw new Error('503');
			return ids.map((id): Section => ({ id, title: id }));
		});
		const loader = new SectionLoader(fetch);
		loader.request('pe', 'imports');
		await vi.runAllTimersAsync();
		expect(loader.get('pe', 'imports')).toEqual({ section: null, error: '503' });

		fail = false;
		loader.request('pe', 'imports');
		await vi.runAllTimersAsync();
		loader.request('pe', 'imports');
		await vi.runAllTimersAsync();
		vi.useRealTimers();

		expect(fetch).toHaveBeenCalledTimes(2);
		expect(loader.get('pe', 'imports')?.section?.id).toBe('imports');
	});
});
