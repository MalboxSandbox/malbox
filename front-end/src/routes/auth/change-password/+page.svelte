<script lang="ts">
	import { goto } from '$app/navigation';
	import Input from '#lib/components/ui/Input.svelte';
	import Button from '#lib/components/ui/Button.svelte';
	import { changePassword } from '#lib/api/auth.ts';
	import { isApiError } from '#lib/api/errors.ts';
	import { auth } from '#lib/stores/auth.svelte.ts';
	import type { PageData } from './$types';

	let { data }: { data: PageData } = $props();

	let current = $state('');
	let next = $state('');
	let confirm = $state('');
	let loading = $state(false);
	let error = $state('');
	let fieldErrors = $state<Record<string, string[]>>({});

	async function handleSubmit(e: Event) {
		e.preventDefault();
		if (loading) return;
		error = '';
		fieldErrors = {};
		if (next !== confirm) {
			fieldErrors = { confirm: ['Passwords do not match'] };
			return;
		}
		loading = true;
		try {
			await changePassword(fetch, current, next);
			// The cached user still carries the pending-change flag.
			auth.clear();
			await goto('/dashboard');
		} catch (err) {
			if (isApiError(err) && err.kind === 'validation' && err.fieldErrors) {
				fieldErrors = err.fieldErrors;
			} else {
				error = isApiError(err) ? err.message : 'Password change failed.';
			}
		} finally {
			loading = false;
		}
	}
</script>

<div class="space-y-8">
	<div class="space-y-2 text-center">
		<h2 class="text-3xl font-semibold text-[var(--color-text-primary)]">Change password</h2>
		<p class="text-[var(--color-text-secondary)]">
			{data.me.password_change_required
				? 'You must choose a new password before continuing.'
				: `Signed in as ${data.me.username}.`}
		</p>
	</div>

	<form onsubmit={handleSubmit} class="space-y-6">
		<Input
			type="password"
			label="Current password"
			bind:value={current}
			required
			autocomplete="current-password"
			error={fieldErrors.current_password?.join(', ') ?? ''}
		/>
		<Input
			type="password"
			label="New password"
			bind:value={next}
			required
			autocomplete="new-password"
			error={fieldErrors.new_password?.join(', ') ?? ''}
		/>
		<Input
			type="password"
			label="Confirm new password"
			bind:value={confirm}
			required
			autocomplete="new-password"
			error={fieldErrors.confirm?.join(', ') ?? ''}
		/>

		{#if error}
			<p class="text-sm text-[var(--color-error)]" role="alert">{error}</p>
		{/if}

		<Button type="submit" {loading}>
			{loading ? 'Saving...' : 'Change password'}
		</Button>
	</form>

	<p class="text-center text-sm">
		<button
			type="button"
			class="text-[var(--color-accent)] transition-colors hover:text-[var(--color-accent-hover)]"
			onclick={() => auth.logout()}
		>
			Sign out
		</button>
	</p>
</div>
