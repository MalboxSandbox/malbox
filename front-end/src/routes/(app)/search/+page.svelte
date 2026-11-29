<script lang="ts">
	import { goto } from '$app/navigation';
	import { search } from '#lib/api/search.ts';
	import { isApiError } from '#lib/api/errors.ts';
	import { toasts } from '#lib/stores/toasts.svelte.ts';
	import { appendClause, clause } from '#lib/search/query.ts';
	import SampleHits from '#lib/components/search/SampleHits.svelte';
	import TaskHits from '#lib/components/search/TaskHits.svelte';
	import ResultHits from '#lib/components/search/ResultHits.svelte';
	import FacetPanel from '#lib/components/search/FacetPanel.svelte';
	import type { ResultHit, SampleHit, SearchIndex, TaskHit } from '#lib/api/types.ts';
	import type { PageData } from './$types';

	interface Props {
		data: PageData;
	}

	let { data }: Props = $props();

	const TABS: { index: SearchIndex; label: string }[] = [
		{ index: 'samples', label: 'Samples' },
		{ index: 'tasks', label: 'Tasks' },
		{ index: 'results', label: 'Results' }
	];

	const EXAMPLES = [
		'network.domain:example.com',
		'verdict:malicious AND type:executable*',
		'label:packed',
		'"command server"'
	];

	let q = $state('');
	let loadingMore = $state(false);
	let extraItems = $state<unknown[]>([]);
	let nextCursor = $state<string | null>(null);
	let hasMore = $state(false);

	$effect(() => {
		q = data.q;
		extraItems = [];
		nextCursor = data.page?.next_cursor ?? null;
		hasMore = data.page?.has_more ?? false;
	});

	const capabilities = $derived(data.capabilities);
	const allItems = $derived(data.page ? [...data.page.items, ...extraItems] : []);

	function navigate(index: SearchIndex, query: string) {
		goto(`/search?index=${index}&q=${encodeURIComponent(query)}`);
	}

	function onSubmit(e: SubmitEvent) {
		e.preventDefault();
		navigate(data.index, q);
	}

	async function loadMore() {
		if (loadingMore || !nextCursor) return;
		loadingMore = true;
		try {
			const page = await search<unknown>(globalThis.fetch, data.index, {
				q: data.q,
				cursor: nextCursor,
				limit: 25
			});
			extraItems = [...extraItems, ...page.items];
			nextCursor = page.next_cursor;
			hasMore = page.has_more;
		} catch (e) {
			const message = isApiError(e) ? e.message : e instanceof Error ? e.message : String(e);
			toasts.push({ kind: 'error', message: `Failed to load more results: ${message}` });
		} finally {
			loadingMore = false;
		}
	}
</script>

<div class="mx-auto max-w-7xl space-y-6">
	<div class="flex flex-wrap items-center justify-between gap-4">
		<h1 class="text-xl font-semibold text-[var(--color-text-primary)]">Search</h1>
		<div class="flex items-center rounded-xl bg-[var(--color-bg-tertiary)] p-1.5">
			{#each TABS as tab (tab.index)}
				<button
					type="button"
					onclick={() => navigate(tab.index, data.q)}
					class="rounded-lg px-4 py-2.5 text-sm font-medium transition-colors {data.index ===
					tab.index
						? 'bg-[var(--color-tab-active)] text-[var(--color-text-primary)]'
						: 'text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)]'}"
				>
					{tab.label}
				</button>
			{/each}
		</div>
	</div>

	<form onsubmit={onSubmit} class="space-y-2">
		<div class="flex gap-3">
			<input
				type="text"
				placeholder="network.domain:example.com AND verdict:malicious"
				bind:value={q}
				aria-label="Search query"
				class="w-full rounded-xl bg-[var(--color-bg-tertiary)] px-4 py-4 font-mono text-sm text-[var(--color-text-primary)] placeholder:text-[var(--color-text-secondary)] transition-colors focus:border-[var(--color-accent)] focus:outline-none"
			/>
			<button
				type="submit"
				class="rounded-lg bg-[var(--color-accent)] px-6 py-3.5 text-sm font-medium text-[var(--color-text-primary)] transition-colors hover:bg-[var(--color-accent-hover)]"
			>
				Search
			</button>
		</div>
		{#if data.error}
			<p class="text-sm text-red-400">{data.error}</p>
		{/if}
	</form>

	{#if capabilities.state === 'reindexing'}
		<div class="rounded-xl bg-amber-500/10 px-4 py-3 text-sm text-amber-200">
			Search index is being rebuilt; results may be incomplete.
		</div>
	{:else if capabilities.state === 'degraded'}
		<div class="rounded-xl bg-red-500/10 px-4 py-3 text-sm text-red-300">
			Search backend error: {capabilities.last_error}
		</div>
	{/if}

	{#if !data.q.trim()}
		<div class="space-y-4 rounded-2xl bg-[var(--color-bg-secondary)] p-8">
			<h2 class="text-sm font-medium text-[var(--color-text-secondary)]">Example queries</h2>
			<ul class="space-y-2">
				{#each EXAMPLES as example (example)}
					<li>
						<button
							type="button"
							onclick={() => navigate(data.index, example)}
							class="rounded bg-[var(--color-bg-tertiary)] px-2 py-1 font-mono text-sm text-[var(--color-text-primary)] transition-colors hover:text-[var(--color-accent)]"
						>
							{example}
						</button>
					</li>
				{/each}
			</ul>
			{#if !capabilities.operators.fuzzy}
				<p class="text-sm text-[var(--color-text-secondary)]">
					Fuzzy (<code>~</code>) and proximity queries need the OpenSearch backend.
				</p>
			{/if}
		</div>
	{:else if data.page}
		<div class="grid gap-6 lg:grid-cols-[1fr_260px]">
			<div class="min-w-0 space-y-4">
				<p class="text-sm text-[var(--color-text-secondary)]">
					{data.page.total.relation === 'gte' ? '≥' : ''}{data.page.total.value} results
				</p>

				{#if data.index === 'samples'}
					<SampleHits hits={allItems as SampleHit[]} />
				{:else if data.index === 'tasks'}
					<TaskHits hits={allItems as TaskHit[]} />
				{:else}
					<ResultHits hits={allItems as ResultHit[]} />
				{/if}

				{#if hasMore}
					<div class="flex justify-center">
						<button
							type="button"
							onclick={loadMore}
							disabled={loadingMore}
							class="rounded-xl bg-[var(--color-bg-secondary)] px-8 py-3 text-sm font-medium text-[var(--color-text-secondary)] transition-colors hover:bg-[var(--color-bg-tertiary)] hover:text-[var(--color-text-primary)] disabled:cursor-not-allowed disabled:opacity-50"
						>
							{#if loadingMore}
								Loading...
							{:else}
								Load More
							{/if}
						</button>
					</div>
				{/if}
			</div>

			{#if data.facets}
				<aside class="space-y-2">
					{#if capabilities.facet_window_days}
						<p class="text-xs text-[var(--color-text-secondary)]">
							Counts cover the last {capabilities.facet_window_days} days
						</p>
					{/if}
					<FacetPanel
						facets={data.facets.facets}
						onSelect={(field, value) =>
							navigate(data.index, appendClause(data.q, clause(field, value)))}
					/>
				</aside>
			{/if}
		</div>
	{/if}
</div>
