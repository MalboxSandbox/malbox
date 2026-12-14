import { goto } from '$app/navigation';
import * as api from '#lib/api/auth.ts';
import { setUnauthorizedHandler, type FetchLike } from '#lib/api/client.ts';
import { isApiError } from '#lib/api/errors.ts';
import type { Me } from '#lib/api/types.ts';

class AuthStore {
	private current = $state<Me | null>(null);

	get user(): Me | null {
		return this.current;
	}

	/**
	 * The signed-in user, or `null` without a valid session. A known user is
	 * cached; `clear` drops it so the next call asks the server again.
	 */
	async load(fetchFn: FetchLike): Promise<Me | null> {
		if (this.current) return this.current;
		try {
			this.current = await api.getMe(fetchFn);
		} catch (err) {
			if (isApiError(err) && err.status === 401) return null;
			throw err;
		}
		return this.current;
	}

	async login(username: string, password: string): Promise<Me> {
		this.current = await api.login(fetch, username, password);
		return this.current;
	}

	async logout(): Promise<void> {
		try {
			await api.logout(fetch);
		} catch {
			// The session is dropped locally either way.
		}
		this.clear();
		await goto('/auth/login');
	}

	can(permission: string): boolean {
		return this.current?.permissions.includes(permission) ?? false;
	}

	clear(): void {
		this.current = null;
	}
}

export const auth = new AuthStore();

setUnauthorizedHandler(() => {
	auth.clear();
	void goto('/auth/login');
});
