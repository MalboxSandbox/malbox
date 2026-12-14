import { describe, expect, it, vi } from 'vitest';
import { request, setUnauthorizedHandler } from './client';
import { kindFromStatus } from './errors';

const respond = (status: number) => async () => new Response(null, { status });

describe('unauthorized handler', () => {
	it('runs on a 401 from an API route', async () => {
		const handler = vi.fn();
		setUnauthorizedHandler(handler);
		await expect(request(respond(401), '/v1/tasks')).rejects.toMatchObject({
			status: 401,
			kind: 'unauthorized'
		});
		expect(handler).toHaveBeenCalledTimes(1);
	});

	it('stays quiet on a 401 from the auth endpoints', async () => {
		const handler = vi.fn();
		setUnauthorizedHandler(handler);
		await expect(request(respond(401), '/v1/auth/login', { method: 'POST' })).rejects.toMatchObject(
			{ status: 401 }
		);
		expect(handler).not.toHaveBeenCalled();
	});

	it('stays quiet on other failures', async () => {
		const handler = vi.fn();
		setUnauthorizedHandler(handler);
		await expect(request(respond(403), '/v1/tasks')).rejects.toMatchObject({ kind: 'forbidden' });
		expect(handler).not.toHaveBeenCalled();
	});
});

describe('kindFromStatus', () => {
	it('names the authentication and throttling statuses', () => {
		expect(kindFromStatus(401)).toBe('unauthorized');
		expect(kindFromStatus(403)).toBe('forbidden');
		expect(kindFromStatus(429)).toBe('rate_limited');
	});
});
