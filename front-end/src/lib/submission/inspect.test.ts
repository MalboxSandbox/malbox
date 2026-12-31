import { describe, expect, it } from 'vitest';
import { findKnown, readKind } from './inspect.ts';

const file = new File(['MZ hello'], 'a.exe');
const answer = (lookup: Response, overview: Response) =>
	(async (url: string) =>
		String(url).includes('?') ? lookup : overview) as unknown as typeof fetch;
const found = (task_ids: number[]) => Response.json({ sample: { id: 4, sha256: 'ab' }, task_ids });

describe('findKnown', () => {
	it('reports the runs, the verdict and the latest run', async () => {
		const overview = Response.json({
			tasks: [
				{ id: 1, partial: true, created_on: '2026-12-01T10:00:00Z' },
				{ id: 2, partial: false, created_on: '2026-12-21T10:00:00Z' }
			],
			aggregate: { worst_verdict: 'malicious' }
		});
		expect(await findKnown(answer(found([1, 2]), overview), file)).toEqual({
			id: 4,
			sha256: 'ab',
			runs: 2,
			verdict: 'malicious',
			incomplete: false,
			lastRun: '2026-12-21T10:00:00Z'
		});
	});

	it('still reports the runs without the overview', async () => {
		const failed = new Response('{}', { status: 500 });
		expect(await findKnown(answer(found([1]), failed), file)).toMatchObject({
			runs: 1,
			verdict: null,
			lastRun: null
		});
	});

	it('treats a new file, one without runs and a failed lookup alike', async () => {
		const none = Response.json({});
		expect(await findKnown(answer(new Response('{}', { status: 404 }), none), file)).toBeNull();
		expect(await findKnown(answer(found([]), none), file)).toBeNull();
	});
});

describe('readKind', () => {
	it('reads the start of the file', async () => {
		expect((await readKind(file))?.label).toBe('Windows program');
	});
});
