<script lang="ts">
	import { invalidate } from '$app/navigation';
	import { changePassword, revokeSession } from '#lib/api/auth.ts';
	import { isApiError } from '#lib/api/errors.ts';
	import { toasts } from '#lib/stores/toasts.svelte.ts';
	import type { Session } from '#lib/api/types.ts';
	import type { PageData } from './$types';

	let { data }: { data: PageData } = $props();

	let current = $state('');
	let next = $state('');
	let confirmation = $state('');
	let busy = $state(false);
	let fieldErrors = $state<Record<string, string[]>>({});

	const formatTime = (iso: string) => new Date(iso).toLocaleString();

	async function handlePassword(e: SubmitEvent) {
		e.preventDefault();
		if (busy) return;
		fieldErrors = {};
		if (next !== confirmation) {
			fieldErrors = { confirm: ['Passwords do not match'] };
			return;
		}
		busy = true;
		try {
			await changePassword(fetch, current, next);
			toasts.push({
				kind: 'success',
				message: 'Password changed. Your other sessions were signed out.'
			});
			current = '';
			next = '';
			confirmation = '';
			await invalidate('malbox:sessions');
		} catch (err) {
			if (isApiError(err) && err.kind === 'validation' && err.fieldErrors) {
				fieldErrors = err.fieldErrors;
			} else {
				const msg = isApiError(err) ? err.message : 'Password change failed.';
				toasts.push({ kind: 'error', message: msg });
			}
		} finally {
			busy = false;
		}
	}

	async function handleRevoke(session: Session) {
		if (!confirm('Sign out this session?')) return;
		try {
			await revokeSession(fetch, session.id);
			toasts.push({ kind: 'success', message: 'Session revoked.' });
			await invalidate('malbox:sessions');
		} catch (err) {
			const msg = isApiError(err) ? err.message : 'Revoke failed.';
			toasts.push({ kind: 'error', message: msg });
		}
	}

	const INPUT =
		'w-full rounded-lg bg-[var(--color-bg-tertiary)] px-4 py-2 text-sm text-[var(--color-text-primary)] focus:outline-none focus:ring-2 focus:ring-[var(--color-accent)]/30';
	const GRID = 'grid grid-cols-[1.5fr_170px_170px_170px_90px] gap-4';
</script>

<div class="mx-auto max-w-7xl space-y-6">
	<div class="flex items-center gap-3 text-sm text-[var(--color-text-secondary)]">
		<a href="/settings" class="hover:text-[var(--color-text-primary)]">Settings</a>
		<span>/</span>
		<span class="text-[var(--color-text-primary)]">Account</span>
	</div>

	<h1 class="text-3xl font-semibold text-[var(--color-text-primary)]">Account</h1>

	<div class="space-y-4 rounded-2xl bg-[var(--color-bg-secondary)] p-6">
		<div>
			<h2 class="text-lg font-semibold text-[var(--color-text-primary)]">
				{data.me.display_name ?? data.me.username}
			</h2>
			<p class="text-sm text-[var(--color-text-secondary)]">
				{data.me.username} · {data.me.roles.join(', ') || 'no roles'}
			</p>
		</div>

		<form onsubmit={handlePassword} class="grid max-w-3xl grid-cols-1 gap-4 md:grid-cols-3">
			<div>
				<label for="pw-current" class="mb-1 block text-xs text-[var(--color-text-secondary)]"
					>Current password</label
				>
				<input
					id="pw-current"
					type="password"
					autocomplete="current-password"
					bind:value={current}
					required
					class={INPUT}
				/>
				{#if fieldErrors.current_password}
					<span class="mt-1 block text-xs text-red-400"
						>{fieldErrors.current_password.join(', ')}</span
					>
				{/if}
			</div>
			<div>
				<label for="pw-new" class="mb-1 block text-xs text-[var(--color-text-secondary)]"
					>New password</label
				>
				<input
					id="pw-new"
					type="password"
					autocomplete="new-password"
					bind:value={next}
					required
					class={INPUT}
				/>
				{#if fieldErrors.new_password}
					<span class="mt-1 block text-xs text-red-400">{fieldErrors.new_password.join(', ')}</span>
				{/if}
			</div>
			<div>
				<label for="pw-confirm" class="mb-1 block text-xs text-[var(--color-text-secondary)]"
					>Confirm new password</label
				>
				<input
					id="pw-confirm"
					type="password"
					autocomplete="new-password"
					bind:value={confirmation}
					required
					class={INPUT}
				/>
				{#if fieldErrors.confirm}
					<span class="mt-1 block text-xs text-red-400">{fieldErrors.confirm.join(', ')}</span>
				{/if}
			</div>
			<div class="md:col-span-3">
				<button
					type="submit"
					class="rounded-lg bg-[var(--color-accent)] px-6 py-2 text-sm font-medium text-white transition-colors hover:bg-[var(--color-accent-hover)] disabled:opacity-50"
					disabled={busy}
				>
					{busy ? 'Saving...' : 'Change password'}
				</button>
			</div>
		</form>
	</div>

	<div class="space-y-4 rounded-2xl bg-[var(--color-bg-secondary)] p-6">
		<h2 class="text-lg font-semibold text-[var(--color-text-primary)]">Sessions</h2>
		<div class="overflow-hidden rounded-lg border border-[var(--color-border)]">
			<div
				class="{GRID} border-b border-[var(--color-border)] bg-[var(--color-bg-tertiary)] px-4 py-2 text-xs font-medium text-[var(--color-text-secondary)]"
			>
				<div>Browser</div>
				<div>Signed in</div>
				<div>Last seen</div>
				<div>Expires</div>
				<div></div>
			</div>
			{#each data.sessions as session (session.id)}
				<div
					class="{GRID} items-center border-b border-[var(--color-border)] px-4 py-3 text-sm last:border-b-0"
				>
					<div class="truncate text-[var(--color-text-primary)]" title={session.user_agent ?? ''}>
						{session.user_agent ?? 'Unknown'}
					</div>
					<div class="text-[var(--color-text-secondary)]">{formatTime(session.created_on)}</div>
					<div class="text-[var(--color-text-secondary)]">{formatTime(session.last_seen_on)}</div>
					<div class="text-[var(--color-text-secondary)]">{formatTime(session.expires_on)}</div>
					<div>
						{#if session.current}
							<span
								class="rounded bg-emerald-400/10 px-2 py-0.5 text-xs font-medium text-emerald-400"
							>
								current
							</span>
						{:else}
							<button
								class="rounded-lg px-3 py-1 text-xs text-red-400 transition-colors hover:bg-red-400/10 hover:text-red-300"
								onclick={() => handleRevoke(session)}
							>
								Revoke
							</button>
						{/if}
					</div>
				</div>
			{/each}
		</div>
	</div>
</div>
