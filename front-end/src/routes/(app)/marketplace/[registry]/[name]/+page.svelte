<script lang="ts">
	import { invalidate } from '$app/navigation';
	import InstallDialog from '#lib/components/marketplace/InstallDialog.svelte';
	import OperationProgress from '#lib/components/marketplace/OperationProgress.svelte';
	import { removePlugin, updatePlugin } from '#lib/api/marketplace.ts';
	import { outcomeToast, type OperationOutcome } from '#lib/api/operations.ts';
	import { isApiError } from '#lib/api/errors.ts';
	import { auth } from '#lib/stores/auth.svelte.ts';
	import { toasts } from '#lib/stores/toasts.svelte.ts';
	import type { PluginOperation } from '#lib/api/types.ts';
	import type { PageData } from './$types';

	let { data }: { data: PageData } = $props();

	const plugin = $derived(data.detail.plugin);
	const latest = $derived(plugin.latest);
	const canManage = $derived(auth.can('plugin:manage'));

	let installOpen = $state(false);
	let busy = $state(false);
	let operations = $state<PluginOperation[]>([]);

	const PROVENANCE: Record<string, string> = {
		'malbox-release-workflow': 'Verified build',
		none: 'Unverified build'
	};
	const RUNTIME: Record<string, string> = { native: 'Native', python: 'Python', wasm: 'WASM' };

	async function start(run: () => Promise<PluginOperation>, failure: string) {
		if (busy) return;
		busy = true;
		try {
			const op = await run();
			operations = [op, ...operations];
		} catch (err) {
			const msg = isApiError(err) ? err.message : failure;
			toasts.push({ kind: 'error', message: msg });
		} finally {
			busy = false;
		}
	}

	function handleUpdate() {
		void start(() => updatePlugin(fetch, { plugin: plugin.name }), 'Update failed.');
	}

	function handleRemove() {
		if (!confirm(`Remove plugin "${plugin.name}"?`)) return;
		void start(() => removePlugin(fetch, plugin.name), 'Removal failed.');
	}

	async function handleDone(op: PluginOperation, outcome: OperationOutcome) {
		toasts.push(outcomeToast(op, outcome));
		await Promise.all([invalidate('malbox:marketplace'), invalidate('malbox:plugins')]);
	}

	const BADGE = 'px-2.5 py-0.5 rounded text-xs font-medium';
	const BUTTON =
		'rounded-lg px-4 py-2 text-sm font-medium transition-colors hover:opacity-90 disabled:opacity-50';
	const CARD = 'rounded-xl bg-[var(--color-bg-secondary)] p-6 space-y-4';
</script>

<div class="mx-auto max-w-7xl space-y-6">
	<div class="flex items-center gap-3 text-sm text-[var(--color-text-secondary)]">
		<a href="/marketplace" class="hover:text-[var(--color-text-primary)]">Marketplace</a>
		<span>/</span>
		<span>{plugin.registry}</span>
		<span>/</span>
		<span class="text-[var(--color-text-primary)]">{plugin.name}</span>
	</div>

	<div class="flex flex-wrap items-start justify-between gap-4">
		<div class="space-y-3">
			<div class="flex flex-wrap items-center gap-2">
				<h1 class="text-3xl font-semibold text-[var(--color-text-primary)]">{plugin.name}</h1>
				<span
					class="{BADGE} {plugin.plugin_type === 'host'
						? 'bg-[#6B7FD9]/20 text-[#8B9AE8]'
						: 'bg-[#D86B7D]/20 text-[#E89AA8]'}"
				>
					{plugin.plugin_type === 'host' ? 'Host' : 'Guest'}
				</span>
				{#if latest && latest.runtime !== 'native'}
					<span class="{BADGE} bg-[#516CF9]/20 text-[#7B8FFF]">{RUNTIME[latest.runtime]}</span>
				{/if}
				{#if plugin.official}
					<span class="{BADGE} bg-[var(--color-bg-tertiary)] text-[var(--color-text-primary)]"
						>Official</span
					>
				{/if}
				{#if plugin.update_available}
					<span class="{BADGE} bg-amber-400/20 text-amber-300">Update available</span>
				{/if}
				{#if plugin.installed}
					<span class="{BADGE} bg-emerald-400/20 text-emerald-300">
						Installed {plugin.installed.version}
					</span>
				{/if}
				{#if latest?.provenance === 'none'}
					<span class="{BADGE} bg-red-400/20 text-red-300">Unverified build</span>
				{/if}
			</div>
			<p class="max-w-3xl text-sm text-[var(--color-text-secondary)]">{plugin.description}</p>
			<dl class="flex flex-wrap gap-x-6 gap-y-1 text-sm">
				<div class="flex gap-1.5">
					<dt class="text-[var(--color-text-secondary)]">Registry</dt>
					<dd class="text-[var(--color-text-primary)]">{plugin.registry}</dd>
				</div>
				<div class="flex gap-1.5">
					<dt class="text-[var(--color-text-secondary)]">Repository</dt>
					<dd>
						<a
							href="https://github.com/{plugin.repository}"
							target="_blank"
							rel="noopener noreferrer"
							class="text-[var(--color-accent)] hover:underline">{plugin.repository}</a
						>
					</dd>
				</div>
				{#if plugin.authors.length > 0}
					<div class="flex gap-1.5">
						<dt class="text-[var(--color-text-secondary)]">Authors</dt>
						<dd class="text-[var(--color-text-primary)]">{plugin.authors.join(', ')}</dd>
					</div>
				{/if}
				{#if plugin.license}
					<div class="flex gap-1.5">
						<dt class="text-[var(--color-text-secondary)]">License</dt>
						<dd class="text-[var(--color-text-primary)]">{plugin.license}</dd>
					</div>
				{/if}
				{#if plugin.homepage}
					<div class="flex gap-1.5">
						<dt class="text-[var(--color-text-secondary)]">Homepage</dt>
						<dd>
							<a
								href={plugin.homepage}
								target="_blank"
								rel="noopener noreferrer"
								class="text-[var(--color-accent)] hover:underline">{plugin.homepage}</a
							>
						</dd>
					</div>
				{/if}
				{#if plugin.installed}
					<div class="flex gap-1.5">
						<dt class="text-[var(--color-text-secondary)]">Installed</dt>
						<dd class="text-[var(--color-text-primary)]">
							{plugin.installed.pin} ({plugin.installed.source}, {plugin.installed.method})
						</dd>
					</div>
				{/if}
			</dl>
		</div>

		{#if canManage}
			<div class="flex flex-wrap gap-3">
				{#if !plugin.installed}
					<button
						onclick={() => (installOpen = true)}
						disabled={busy}
						class="{BUTTON} bg-[var(--color-accent)] text-white"
					>
						Install
					</button>
				{:else}
					{#if plugin.update_available}
						<button
							onclick={handleUpdate}
							disabled={busy}
							class="{BUTTON} bg-[var(--color-accent)] text-white"
						>
							Update
						</button>
					{/if}
					<button
						onclick={() => (installOpen = true)}
						disabled={busy}
						class="{BUTTON} bg-[var(--color-bg-tertiary)] text-[var(--color-text-primary)]"
					>
						Reinstall
					</button>
					<button
						onclick={handleRemove}
						disabled={busy}
						class="{BUTTON} bg-red-500/20 text-red-300"
					>
						Remove
					</button>
				{/if}
			</div>
		{/if}
	</div>

	{#if operations.length > 0}
		<div class="grid grid-cols-1 gap-4 md:grid-cols-2">
			{#each operations as op (op.id)}
				<OperationProgress operation={op} ondone={(_, outcome) => handleDone(op, outcome)} />
			{/each}
		</div>
	{/if}

	{#if latest?.capabilities}
		{@const caps = latest.capabilities}
		<section class={CARD}>
			<h2 class="text-lg font-semibold text-[var(--color-text-primary)]">Capabilities</h2>
			<dl class="grid grid-cols-1 gap-3 text-sm md:grid-cols-2">
				<div>
					<dt class="text-xs text-[var(--color-text-secondary)]">Network egress</dt>
					<dd class="text-[var(--color-text-primary)]">
						{caps.egress.length ? caps.egress.join(', ') : 'None'}
					</dd>
				</div>
				<div>
					<dt class="text-xs text-[var(--color-text-secondary)]">Secrets</dt>
					<dd class="text-[var(--color-text-primary)]">
						{caps.secrets.length ? caps.secrets.join(', ') : 'None'}
					</dd>
				</div>
				<div>
					<dt class="text-xs text-[var(--color-text-secondary)]">Sample access</dt>
					<dd class="text-[var(--color-text-primary)]">{caps.sample ? 'Yes' : 'No'}</dd>
				</div>
				<div>
					<dt class="text-xs text-[var(--color-text-secondary)]">Rate limits</dt>
					<dd class="text-[var(--color-text-primary)]">
						{caps.rate.length ? caps.rate.join(', ') : 'None'}
					</dd>
				</div>
				<div>
					<dt class="text-xs text-[var(--color-text-secondary)]">Memory</dt>
					<dd class="text-[var(--color-text-primary)]">
						{caps.memory_mb !== null ? `${caps.memory_mb} MiB` : 'Default'}
					</dd>
				</div>
			</dl>
		</section>
	{/if}

	<section class={CARD}>
		<h2 class="text-lg font-semibold text-[var(--color-text-primary)]">Dependencies</h2>
		{#if data.detail.requires.length === 0}
			<p class="text-sm text-[var(--color-text-secondary)]">None.</p>
		{:else}
			<ul class="space-y-2 text-sm">
				{#each data.detail.requires as dep (dep.name)}
					<li class="flex flex-wrap items-baseline gap-2">
						<span class="font-medium text-[var(--color-text-primary)]">{dep.name}</span>
						<span class="text-[var(--color-text-secondary)]">{dep.version}</span>
						{#if dep.unmet}
							<span class="text-xs text-amber-300">{dep.unmet}</span>
						{:else}
							<span class="text-xs text-emerald-400">satisfied</span>
						{/if}
					</li>
				{/each}
			</ul>
		{/if}
	</section>

	<section class={CARD}>
		<h2 class="text-lg font-semibold text-[var(--color-text-primary)]">Releases</h2>
		{#if data.detail.releases.length === 0}
			<p class="text-sm text-[var(--color-text-secondary)]">No releases published yet.</p>
		{:else}
			<div class="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-3">
				{#each data.detail.releases as r (r.version)}
					<div
						class="space-y-1 rounded-lg bg-[var(--color-bg-tertiary)] p-4 text-sm {r.yanked !== null
							? 'opacity-60'
							: ''}"
					>
						<div class="flex flex-wrap items-center gap-2">
							<span class="font-semibold text-[var(--color-text-primary)]">{r.version}</span>
							{#if !r.compatible}
								<span class="{BADGE} bg-red-400/20 text-red-300">incompatible</span>
							{/if}
						</div>
						<p class="text-xs text-[var(--color-text-secondary)]">
							Plugin API {r.api} · {RUNTIME[r.runtime]} · {PROVENANCE[r.provenance]}
						</p>
						{#if r.targets.length > 0}
							<p class="text-xs text-[var(--color-text-secondary)]">
								Targets: {r.targets.join(', ')}
							</p>
						{/if}
						{#if r.yanked !== null}
							<p class="text-xs text-amber-300">yanked: {r.yanked}</p>
						{/if}
					</div>
				{/each}
			</div>
		{/if}
	</section>
</div>

{#if canManage}
	<InstallDialog
		open={installOpen}
		plugin={data.detail}
		onclose={() => (installOpen = false)}
		onstarted={(op) => (operations = [op, ...operations])}
	/>
{/if}
