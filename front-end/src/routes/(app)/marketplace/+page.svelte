<script lang="ts">
	import { invalidate } from '$app/navigation';
	import PluginCard from '#lib/components/PluginCard.svelte';
	import InstallDialog from '#lib/components/marketplace/InstallDialog.svelte';
	import OperationProgress from '#lib/components/marketplace/OperationProgress.svelte';
	import { refreshRegistries } from '#lib/api/marketplace.ts';
	import { outcomeToast, type OperationOutcome } from '#lib/api/operations.ts';
	import { isApiError } from '#lib/api/errors.ts';
	import { auth } from '#lib/stores/auth.svelte.ts';
	import { toasts } from '#lib/stores/toasts.svelte.ts';
	import type { MarketplacePlugin, PluginOperation, PluginType } from '#lib/api/types.ts';
	import type { PageData } from './$types';

	let { data }: { data: PageData } = $props();

	type Tab = 'all' | PluginType;
	const tabs: { id: Tab; label: string }[] = [
		{ id: 'all', label: 'All' },
		{ id: 'host', label: 'Host' },
		{ id: 'guest', label: 'Guest' }
	];

	let searchQuery = $state('');
	let activeTab = $state<Tab>('all');
	let refreshing = $state(false);
	let installOpen = $state(false);
	let operations = $state<PluginOperation[]>([]);

	const canManage = $derived(auth.can('plugin:manage'));
	const problems = $derived(
		data.registries.flatMap((r) => r.problems.map((p) => `${r.name}: ${p}`))
	);

	function matches(p: MarketplacePlugin, query: string): boolean {
		if (!query) return true;
		return [p.name, p.description, ...p.keywords, ...p.categories].some((s) =>
			s.toLowerCase().includes(query)
		);
	}

	const filtered = $derived.by(() => {
		const query = searchQuery.trim().toLowerCase();
		return data.plugins.filter(
			(p) => (activeTab === 'all' || p.plugin_type === activeTab) && matches(p, query)
		);
	});
	const sections = $derived([
		{
			title: 'Official',
			subtitle: "Plugins maintained by their registry's owner",
			items: filtered.filter((p) => p.official)
		},
		{
			title: 'Community',
			subtitle: 'Plugins published by the community',
			items: filtered.filter((p) => !p.official)
		}
	]);

	async function handleRefresh() {
		if (refreshing) return;
		refreshing = true;
		try {
			const reports = await refreshRegistries(fetch);
			const failed = reports.filter((r) => r.error !== null);
			for (const r of failed) {
				toasts.push({ kind: 'error', message: `Registry ${r.name}: ${r.error}` });
			}
			if (failed.length === 0) toasts.push({ kind: 'success', message: 'Registries refreshed.' });
			await invalidate('malbox:marketplace');
		} catch (err) {
			const msg = isApiError(err) ? err.message : 'Refresh failed.';
			toasts.push({ kind: 'error', message: msg });
		} finally {
			refreshing = false;
		}
	}

	async function handleDone(op: PluginOperation, outcome: OperationOutcome) {
		toasts.push(outcomeToast(op, outcome));
		await Promise.all([invalidate('malbox:marketplace'), invalidate('malbox:plugins')]);
	}

	const BUTTON =
		'rounded-lg px-4 py-2 text-sm font-medium transition-colors hover:opacity-90 disabled:opacity-50';
</script>

<div class="max-w-7xl mx-auto space-y-8">
	<div class="flex flex-wrap items-center justify-between gap-4">
		<h1 class="text-[var(--color-text-primary)] text-3xl font-semibold">Marketplace</h1>

		<div class="flex flex-wrap items-center gap-3">
			<div class="flex items-center bg-[var(--color-bg-tertiary)] rounded-xl p-1.5">
				{#each tabs as tab (tab.id)}
					<button
						onclick={() => (activeTab = tab.id)}
						class="px-5 py-2.5 rounded-lg text-sm font-medium transition-colors {activeTab ===
						tab.id
							? 'bg-[var(--color-tab-active)] text-[var(--color-text-primary)]'
							: 'text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)]'}"
					>
						{tab.label}
					</button>
				{/each}
			</div>

			{#if canManage}
				<button
					onclick={handleRefresh}
					disabled={refreshing}
					class="{BUTTON} bg-[var(--color-bg-tertiary)] text-[var(--color-text-primary)]"
				>
					{refreshing ? 'Refreshing…' : 'Refresh registries'}
				</button>
				<button
					onclick={() => (installOpen = true)}
					class="{BUTTON} bg-[var(--color-accent)] text-white"
				>
					Install from repository
				</button>
			{/if}
		</div>
	</div>

	{#if operations.length > 0}
		<div class="grid grid-cols-1 gap-4 md:grid-cols-2">
			{#each operations as op (op.id)}
				<OperationProgress operation={op} ondone={(_, outcome) => handleDone(op, outcome)} />
			{/each}
		</div>
	{/if}

	<div class="bg-[var(--color-bg-secondary)] px-6 py-12 rounded-2xl flex flex-col gap-12">
		<div class="space-y-12">
			<div class="text-center max-w-3xl mx-auto space-y-6">
				<h2 class="text-[var(--color-text-primary)] text-3xl font-semibold">
					Discover plugins for every stage of analysis
				</h2>
				<p class="text-[var(--color-text-secondary)] text-md max-w-2xl mx-auto">
					Host plugins analyse samples and artifacts on the daemon; guest plugins run inside the
					analysis VM. Every plugin listed here comes from a configured registry.
				</p>
			</div>

			<div class="relative max-w-3xl mx-auto">
				<svg
					class="absolute left-4 top-1/2 -translate-y-1/2 w-4 h-4 text-[var(--color-text-secondary)]"
					viewBox="0 0 24 24"
					fill="none"
					stroke="currentColor"
					stroke-width="2"
				>
					<circle cx="11" cy="11" r="8" />
					<path d="m21 21-4.35-4.35" />
				</svg>
				<input
					type="text"
					placeholder="Search"
					bind:value={searchQuery}
					class="w-full pl-12 pr-4 py-3 bg-[var(--color-bg-tertiary)] rounded-lg text-[var(--color-text-primary)] text-sm placeholder:text-[var(--color-text-secondary)] focus:outline-none focus:ring-2 focus:ring-[var(--color-accent)]/30 transition-all"
				/>
			</div>
		</div>

		{#if data.plugins.length === 0}
			<div class="space-y-2 text-center">
				<p class="text-[var(--color-text-secondary)] text-sm">No registry has been fetched yet.</p>
				{#each problems as problem (problem)}
					<p class="text-xs text-amber-300">{problem}</p>
				{/each}
			</div>
		{:else}
			{#each sections as section (section.title)}
				<div class="space-y-4">
					<div>
						<h2 class="text-[var(--color-text-primary)] text-2xl font-semibold">
							{section.title}
						</h2>
						<p class="text-[var(--color-text-secondary)] text-sm">{section.subtitle}</p>
					</div>

					{#if section.items.length === 0}
						<p class="text-[var(--color-text-secondary)] text-sm">No plugins match.</p>
					{:else}
						<div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
							{#each section.items as item (`${item.registry}/${item.name}`)}
								<PluginCard {item} />
							{/each}
						</div>
					{/if}
				</div>
			{/each}
		{/if}
	</div>
</div>

{#if canManage}
	<InstallDialog
		open={installOpen}
		plugin={null}
		onclose={() => (installOpen = false)}
		onstarted={(op) => (operations = [op, ...operations])}
	/>
{/if}
