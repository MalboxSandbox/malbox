import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { Me } from '#lib/api/types.ts';

vi.mock('$app/navigation', () => ({ goto: vi.fn() }));

import { auth } from './auth.svelte';

const me: Me = {
	id: '7c1f0d4e-0000-4000-8000-000000000001',
	username: 'alice',
	display_name: null,
	roles: ['viewer'],
	permissions: ['task:read'],
	credential: 'session',
	password_change_required: false
};

const json = (status: number, body: unknown) =>
	vi.fn(
		async () =>
			new Response(JSON.stringify(body), {
				status,
				headers: { 'content-type': 'application/json' }
			})
	);

beforeEach(() => {
	auth.clear();
});

describe('auth.load', () => {
	it('is null without a session and asks again next time', async () => {
		const fetchFn = json(401, { error: 'Unauthorized' });
		expect(await auth.load(fetchFn)).toBeNull();
		expect(auth.user).toBeNull();
		expect(await auth.load(fetchFn)).toBeNull();
		expect(fetchFn).toHaveBeenCalledTimes(2);
	});

	it('caches the signed-in user until cleared', async () => {
		const fetchFn = json(200, me);
		expect(await auth.load(fetchFn)).toEqual(me);
		expect(await auth.load(fetchFn)).toEqual(me);
		expect(fetchFn).toHaveBeenCalledTimes(1);
		auth.clear();
		await auth.load(fetchFn);
		expect(fetchFn).toHaveBeenCalledTimes(2);
	});

	it('propagates failures other than 401', async () => {
		await expect(auth.load(json(500, { error: 'boom' }))).rejects.toMatchObject({ status: 500 });
	});
});

describe('auth.can', () => {
	it('answers from the loaded permissions', async () => {
		expect(auth.can('task:read')).toBe(false);
		await auth.load(json(200, me));
		expect(auth.can('task:read')).toBe(true);
		expect(auth.can('task:create')).toBe(false);
	});
});
