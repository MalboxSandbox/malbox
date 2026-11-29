<script lang="ts">
	import SubmissionsTable from '#lib/components/SubmissionsTable.svelte';
	import FiltersModal from '#lib/components/FiltersModal.svelte';
	import { goto } from '$app/navigation';
	import { listTasks } from '#lib/api/tasks.ts';
	import {
		activeFilterCount,
		submissionFiltersQuery,
		toListTasksParams,
		type SubmissionFilters
	} from '#lib/submissions/filters.ts';
	import type { PageData } from './$types';
	import type { Platform, Task, TaskStatus } from '#lib/api/types.ts';

	interface Props {
		data: PageData;
	}

	let { data }: Props = $props();

	let searchQuery = $state('');
	let showFilters = $state(false);
	let loadingMore = $state(false);
	let extraTasks = $state<Task[]>([]);
	let nextCursor = $state<string | null>(null);
	let hasMore = $state(false);

	$effect(() => {
		extraTasks = [];
		nextCursor = data.tasks.next_cursor;
		hasMore = data.tasks.has_more;
	});

	const tabs: { label: string; statuses: TaskStatus[] }[] = [
		{ label: 'All', statuses: [] },
		{ label: 'Finished', statuses: ['completed'] },
		{ label: 'Pending', statuses: ['pending', 'running'] }
	];

	const activeTab = $derived(
		tabs.find((t) => t.statuses.join(',') === data.filters.statuses.join(','))?.label ?? null
	);

	function applyFilters(filters: SubmissionFilters) {
		goto(`/submissions${submissionFiltersQuery(filters)}`, { reset: false });
	}

	async function loadMore() {
		if (loadingMore || !nextCursor) return;
		loadingMore = true;
		try {
			const page = await listTasks(globalThis.fetch, {
				...toListTasksParams(data.filters),
				cursor: nextCursor,
				limit: 50
			});
			extraTasks = [...extraTasks, ...page.items];
			nextCursor = page.next_cursor;
			hasMore = page.has_more;
		} finally {
			loadingMore = false;
		}
	}

	const allTasks = $derived([...data.tasks.items, ...extraTasks]);

	// Filter options come from the configured machines and the loaded tasks; the
	// currently applied values are always offered so they stay selectable.
	const platformOptions = $derived(
		[
			...new Set<Platform>([
				...data.platforms,
				...(data.filters.platform ? [data.filters.platform] : [])
			])
		].sort()
	);
	const ownerOptions = $derived(
		[...new Set(allTasks.flatMap((t) => (t.owner ? [t.owner] : [])))].sort()
	);
	const tagOptions = $derived([...new Set(allTasks.flatMap((t) => t.tags ?? []))].sort());

	const filterCount = $derived(activeFilterCount(data.filters));

	const filtered = $derived(() => {
		const q = searchQuery.trim().toLowerCase();
		if (!q) return allTasks;
		return allTasks.filter(
			(t) =>
				t.target.toLowerCase().includes(q) ||
				t.tags?.some((tag) => tag.toLowerCase().includes(q)) ||
				t.created_on.includes(q)
		);
	});
</script>

<div class="mx-auto max-w-7xl space-y-6">
	<div class="flex items-center justify-between gap-4">
		<div class="relative max-w-md flex-1">
			<input
				type="text"
				placeholder="Search"
				bind:value={searchQuery}
				class="w-full rounded-xl bg-[var(--color-bg-tertiary)] px-4 py-4 text-sm text-[var(--color-text-primary)] placeholder:text-[var(--color-text-secondary)] transition-colors focus:border-[var(--color-accent)] focus:outline-none"
			/>
		</div>

		<div class="flex items-center gap-6">
			<div class="flex items-center rounded-xl bg-[var(--color-bg-tertiary)] p-1.5">
				{#each tabs as tab (tab.label)}
					<button
						onclick={() => applyFilters({ ...data.filters, statuses: tab.statuses })}
						class="rounded-lg px-4 py-2.5 text-sm font-medium transition-colors {activeTab ===
						tab.label
							? 'bg-[var(--color-tab-active)] text-[var(--color-text-primary)]'
							: 'text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)]'}"
					>
						{tab.label}
					</button>
				{/each}
			</div>

			<button
				onclick={() => (showFilters = true)}
				class="rounded-lg bg-[var(--color-accent)] px-6 py-3.5 text-sm font-medium text-[var(--color-text-primary)] transition-colors hover:bg-[var(--color-accent-hover)]"
			>
				Filters{filterCount > 0 ? ` (${filterCount})` : ''}
			</button>
		</div>
	</div>

	<SubmissionsTable tasks={filtered()} />

	{#if hasMore}
		<div class="flex justify-center">
			<button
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

<FiltersModal
	isOpen={showFilters}
	filters={data.filters}
	platforms={platformOptions}
	owners={ownerOptions}
	tags={tagOptions}
	onClose={() => (showFilters = false)}
	onApply={applyFilters}
/>
