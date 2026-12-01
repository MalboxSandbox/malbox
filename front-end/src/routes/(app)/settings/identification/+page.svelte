<script lang="ts">
	import { invalidate } from '$app/navigation';
	import { subscribeEvents } from '#lib/api/events.ts';
	import Overview from '#lib/components/identify/Overview.svelte';
	import SourcesTab from '#lib/components/identify/SourcesTab.svelte';
	import MappingsTab from '#lib/components/identify/MappingsTab.svelte';
	import MagikaTab from '#lib/components/identify/MagikaTab.svelte';
	import TestBench from '#lib/components/identify/TestBench.svelte';
	import { IdentifyDraftState } from '#lib/identify/draft.svelte.ts';
	import { secondaryButton } from '#lib/identify/styles.ts';
	import { toasts } from '#lib/stores/toasts.svelte.ts';
	import type { IdentifyLiveEvent } from '#lib/api/types.ts';
	import type { PageData } from './$types';

	interface Props {
		data: PageData;
	}

	let { data }: Props = $props();

	type Tab = 'overview' | 'rules' | 'mappings' | 'magika' | 'magic' | 'test';
	const tabs: { id: Tab; label: string }[] = [
		{ id: 'overview', label: 'Overview' },
		{ id: 'rules', label: 'Rules' },
		{ id: 'mappings', label: 'Mappings' },
		{ id: 'magika', label: 'Magika' },
		{ id: 'magic', label: 'Magic' },
		{ id: 'test', label: 'Test' }
	];

	let activeTab = $state<Tab>('overview');
	const draft = new IdentifyDraftState();
	/** Generation announced by an event while edits were unsaved. */
	let reloadedGeneration = $state<number | null>(null);

	async function refresh() {
		await invalidate('malbox:identify');
	}

	async function discardAndReload() {
		draft.reset();
		reloadedGeneration = null;
		await refresh();
	}

	/** Latest change event, handled once no save of this page is in flight. */
	let pendingEvent = $state<IdentifyLiveEvent | null>(null);

	$effect(() => {
		if (pendingEvent === null || draft.saving > 0) return;
		const e = pendingEvent;
		pendingEvent = null;
		// A save of this page refreshes the page itself.
		if (draft.isOwn(e.generation)) return;
		if (!e.ok) {
			toasts.push({
				kind: 'error',
				message: `Sources on disk failed to reload; the previous ones stay active. ${e.error ?? ''}`
			});
			if (!draft.dirty) void refresh();
		} else if (draft.dirty) {
			reloadedGeneration = e.generation;
		} else {
			void refresh();
		}
	});

	$effect(() =>
		subscribeEvents(
			{},
			{
				identify: (e) => {
					pendingEvent = e;
				},
				resync: () => {
					if (!draft.dirty) void refresh();
				}
			}
		)
	);
</script>

<datalist id="identify-types">
	{#each data.types as t (t.artifact_type)}
		<option value={t.artifact_type}>{t.extension ?? ''}</option>
	{/each}
</datalist>

<div class="mx-auto max-w-7xl space-y-6">
	<div class="flex items-center gap-3 text-sm text-[var(--color-text-secondary)]">
		<a href="/settings" class="hover:text-[var(--color-text-primary)]">Settings</a>
		<span>/</span>
		<span class="text-[var(--color-text-primary)]">Identification</span>
	</div>

	<div class="flex flex-wrap items-center justify-between gap-4">
		<h1 class="text-3xl font-semibold text-[var(--color-text-primary)]">Identification</h1>
		<div class="flex items-center rounded-xl bg-[var(--color-bg-tertiary)] p-1.5">
			{#each tabs as tab (tab.id)}
				<button
					onclick={() => (activeTab = tab.id)}
					class="rounded-lg px-4 py-2 text-sm font-medium transition-colors {activeTab === tab.id
						? 'bg-[var(--color-tab-active)] text-[var(--color-text-primary)]'
						: 'text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)]'}"
				>
					{tab.label}
				</button>
			{/each}
		</div>
	</div>

	{#if reloadedGeneration !== null}
		<div
			class="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-400/40 bg-amber-400/10 p-4 text-sm text-amber-200"
		>
			<span>
				Sources reloaded (generation {reloadedGeneration}). Your unsaved edits are based on the
				previous sources.
			</span>
			<button class={secondaryButton} onclick={discardAndReload}>Reload and discard edits</button>
		</div>
	{/if}

	{#if activeTab === 'overview'}
		<Overview status={data.status} />
	{:else if activeTab === 'rules' || activeTab === 'magic'}
		{#key activeTab}
			<SourcesTab
				kind={activeTab}
				files={data.sources[activeTab]}
				{draft}
				config={data.config}
				configEtag={data.configEtag}
				onsaved={refresh}
			/>
		{/key}
	{:else if activeTab === 'mappings'}
		<MappingsTab
			{draft}
			config={data.config}
			configEtag={data.configEtag}
			stock={data.stock}
			onsaved={refresh}
		/>
	{:else if activeTab === 'magika'}
		<MagikaTab
			{draft}
			config={data.config}
			configEtag={data.configEtag}
			stock={data.stock}
			onsaved={refresh}
		/>
	{:else}
		<TestBench {draft} />
	{/if}
</div>
