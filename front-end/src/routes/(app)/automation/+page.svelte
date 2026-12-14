<script lang="ts">
	import { invalidate } from '$app/navigation';
	import { createApiKey, revokeApiKey } from '#lib/api/auth.ts';
	import { isApiError } from '#lib/api/errors.ts';
	import { auth } from '#lib/stores/auth.svelte.ts';
	import { toasts } from '#lib/stores/toasts.svelte.ts';
	import CopyButton from '#lib/components/ui/CopyButton.svelte';
	import type { ApiKey } from '#lib/api/types.ts';
	import type { PageData } from './$types';

	let { data }: { data: PageData } = $props();

	const grantable = $derived(auth.user?.permissions ?? []);

	let showCreate = $state(false);
	let name = $state('');
	let restrict = $state(false);
	let permissions = $state<string[]>([]);
	/** Bound to a number input: a number once filled in, `null` while empty. */
	let expiresInDays = $state<number | null>(null);
	let busy = $state(false);
	let fieldErrors = $state<Record<string, string[]>>({});
	/** The token of the key just created; the server never returns it again. */
	let created = $state<{ name: string; token: string } | null>(null);

	const formatTime = (iso: string | null, none: string) =>
		iso ? new Date(iso).toLocaleString() : none;

	async function handleCreate(e: SubmitEvent) {
		e.preventDefault();
		if (busy) return;
		busy = true;
		fieldErrors = {};
		try {
			const res = await createApiKey(fetch, {
				name: name.trim(),
				...(restrict && { permissions }),
				...(typeof expiresInDays === 'number' && { expires_in_days: expiresInDays })
			});
			created = { name: res.key.name, token: res.token };
			name = '';
			restrict = false;
			permissions = [];
			expiresInDays = null;
			showCreate = false;
			await invalidate('malbox:api-keys');
		} catch (err) {
			if (isApiError(err) && err.kind === 'validation' && err.fieldErrors) {
				fieldErrors = err.fieldErrors;
			} else if (isApiError(err) && err.kind === 'conflict') {
				fieldErrors = { name: ['A key with this name already exists'] };
			} else {
				const msg = isApiError(err) ? err.message : 'Key creation failed.';
				toasts.push({ kind: 'error', message: msg });
			}
		} finally {
			busy = false;
		}
	}

	async function handleRevoke(key: ApiKey) {
		if (!confirm(`Revoke API key "${key.name}"? Clients using it stop working immediately.`))
			return;
		try {
			await revokeApiKey(fetch, key.id);
			toasts.push({ kind: 'success', message: `API key "${key.name}" revoked.` });
			await invalidate('malbox:api-keys');
		} catch (err) {
			const msg = isApiError(err) ? err.message : 'Revoke failed.';
			toasts.push({ kind: 'error', message: msg });
		}
	}

	const INPUT =
		'w-full rounded-lg bg-[var(--color-bg-tertiary)] px-4 py-2 text-sm text-[var(--color-text-primary)] placeholder:text-[var(--color-text-secondary)] focus:outline-none focus:ring-2 focus:ring-[var(--color-accent)]/30';
	const GRID = 'grid grid-cols-[1fr_130px_1.5fr_170px_170px_80px] gap-4';
</script>

<div class="mx-auto max-w-7xl space-y-6">
	<div class="flex items-center justify-between">
		<div>
			<h1 class="text-3xl font-semibold text-[var(--color-text-primary)]">API keys</h1>
			<p class="mt-1 text-sm text-[var(--color-text-secondary)]">
				Keys authenticate scripts and the CLI as you: send
				<code class="text-[var(--color-text-primary)]">Authorization: Bearer &lt;token&gt;</code>.
			</p>
		</div>
		<button
			onclick={() => (showCreate = !showCreate)}
			class="rounded-lg bg-[var(--color-accent)] px-4 py-2 text-sm font-medium text-white transition-colors hover:opacity-90"
		>
			{showCreate ? 'Cancel' : 'Create key'}
		</button>
	</div>

	{#if created}
		<div class="space-y-3 rounded-xl border border-emerald-400/40 bg-emerald-400/5 p-6">
			<div class="flex items-start justify-between gap-4">
				<p class="text-sm text-[var(--color-text-primary)]">
					Token of "{created.name}". Copy it now: it is not shown again.
				</p>
				<button
					type="button"
					class="text-xs text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)]"
					onclick={() => (created = null)}
				>
					Dismiss
				</button>
			</div>
			<div class="flex items-center gap-3 rounded-lg bg-[var(--color-bg-tertiary)] px-4 py-3">
				<code class="min-w-0 flex-1 break-all text-sm text-[var(--color-text-primary)]"
					>{created.token}</code
				>
				<CopyButton value={created.token} />
			</div>
		</div>
	{/if}

	{#if showCreate}
		<div class="rounded-xl border border-[var(--color-border)] bg-[var(--color-bg-secondary)] p-6">
			<form onsubmit={handleCreate} class="grid grid-cols-1 gap-4 md:grid-cols-2">
				<div>
					<label for="key-name" class="mb-1 block text-xs text-[var(--color-text-secondary)]"
						>Name</label
					>
					<input
						id="key-name"
						type="text"
						bind:value={name}
						required
						maxlength="64"
						class={INPUT}
					/>
					{#if fieldErrors.name}
						<span class="mt-1 block text-xs text-red-400">{fieldErrors.name.join(', ')}</span>
					{/if}
				</div>

				<div>
					<label for="key-expiry" class="mb-1 block text-xs text-[var(--color-text-secondary)]"
						>Expires in (days)</label
					>
					<input
						id="key-expiry"
						type="number"
						min="1"
						max="3650"
						step="1"
						bind:value={expiresInDays}
						placeholder="never"
						class={INPUT}
					/>
					{#if fieldErrors.expires_in_days}
						<span class="mt-1 block text-xs text-red-400"
							>{fieldErrors.expires_in_days.join(', ')}</span
						>
					{/if}
				</div>

				<fieldset class="md:col-span-2">
					<legend class="mb-2 text-xs text-[var(--color-text-secondary)]">Permissions</legend>
					<label class="flex items-center gap-2 text-sm text-[var(--color-text-primary)]">
						<input type="checkbox" bind:checked={restrict} />
						Restrict this key to selected permissions (otherwise it holds all of yours)
					</label>
					{#if restrict}
						<div class="mt-3 grid grid-cols-2 gap-2 md:grid-cols-4">
							{#each grantable as p (p)}
								<label class="flex items-center gap-2 text-sm text-[var(--color-text-primary)]">
									<input type="checkbox" value={p} bind:group={permissions} />
									<code>{p}</code>
								</label>
							{/each}
						</div>
					{/if}
					{#if fieldErrors.permissions}
						<span class="mt-1 block text-xs text-red-400">{fieldErrors.permissions.join(', ')}</span
						>
					{/if}
				</fieldset>

				<div class="md:col-span-2">
					<button
						type="submit"
						class="rounded-lg bg-[var(--color-accent)] px-6 py-2 text-sm font-medium text-white transition-colors hover:bg-[var(--color-accent-hover)] disabled:opacity-50"
						disabled={busy}
					>
						{busy ? 'Creating...' : 'Create'}
					</button>
				</div>
			</form>
		</div>
	{/if}

	<div class="rounded-2xl bg-[var(--color-bg-secondary)] p-6">
		{#if data.keys.length === 0}
			<p class="py-12 text-center text-sm text-[var(--color-text-secondary)]">
				No API keys. Click "Create key" to add one.
			</p>
		{:else}
			<div class="overflow-hidden rounded-lg border border-[var(--color-border)]">
				<div
					class="{GRID} border-b border-[var(--color-border)] bg-[var(--color-bg-tertiary)] px-4 py-2 text-xs font-medium text-[var(--color-text-secondary)]"
				>
					<div>Name</div>
					<div>Prefix</div>
					<div>Permissions</div>
					<div>Expires</div>
					<div>Last used</div>
					<div></div>
				</div>
				{#each data.keys as key (key.id)}
					<div
						class="{GRID} items-center border-b border-[var(--color-border)] px-4 py-3 text-sm last:border-b-0"
					>
						<div class="truncate text-[var(--color-text-primary)]" title={key.name}>{key.name}</div>
						<code class="text-[var(--color-text-secondary)]">{key.prefix}…</code>
						<div class="text-[var(--color-text-secondary)]">
							{key.permissions === null ? 'All' : key.permissions.join(', ') || 'None'}
						</div>
						<div class="text-[var(--color-text-secondary)]">
							{formatTime(key.expires_on, 'Never')}
						</div>
						<div class="text-[var(--color-text-secondary)]">
							{formatTime(key.last_used_on, 'Never')}
						</div>
						<div>
							<button
								class="rounded-lg px-3 py-1 text-xs text-red-400 transition-colors hover:bg-red-400/10 hover:text-red-300"
								onclick={() => handleRevoke(key)}
							>
								Revoke
							</button>
						</div>
					</div>
				{/each}
			</div>
		{/if}
	</div>
</div>
