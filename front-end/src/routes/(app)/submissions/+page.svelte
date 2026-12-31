<script lang="ts" module>
	// eslint-disable-next-line svelte/prefer-svelte-reactivity -- navigation memo, never rendered
	const visitedCursors = new Map<string, (string | undefined)[]>();
</script>

<script lang="ts">
	import SubmissionsTable from '#lib/components/SubmissionsTable.svelte';
	import FiltersModal from '#lib/components/FiltersModal.svelte';
	import { goto, invalidate } from '$app/navigation';
	import { refreshOnEvents } from '#lib/api/events.ts';
	import {
		activeFilterCount,
		submissionFiltersQuery,
		type SubmissionFilters
	} from '#lib/submissions/filters.ts';
	import type { PageData } from './$types';
	import type { Platform, TaskStatus } from '#lib/api/types.ts';

	interface Props {
		data: PageData;
	}

	let { data }: Props = $props();

	let showFilters = $state(false);

	// Status changes update the listed runs, and whether each is complete.
	$effect(() => refreshOnEvents({}, () => invalidate('malbox:tasks')));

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

	const filtersQuery = $derived(submissionFiltersQuery(data.filters));

	// Cursor of each page already visited for these filters, so Previous can
	// step back (the task list API only hands out forward cursors).
	function cursorsFor(key: string): (string | undefined)[] {
		let list = visitedCursors.get(key);
		if (!list) {
			list = [undefined];
			visitedCursors.set(key, list);
		}
		return list;
	}

	function pageHref(page: number, cursor: string | undefined): string {
		// eslint-disable-next-line svelte/prefer-svelte-reactivity -- local computation variable
		const params = new URLSearchParams(filtersQuery.slice(1));
		if (cursor && page > 1) {
			params.set('cursor', cursor);
			params.set('page', String(page));
		}
		const qs = params.toString();
		return `/submissions${qs ? `?${qs}` : ''}`;
	}

	function nextPage() {
		const next = data.tasks.next_cursor;
		if (!next) return;
		cursorsFor(filtersQuery)[data.page] = next;
		goto(pageHref(data.page + 1, next));
	}

	function previousPage() {
		const target = data.page - 1;
		const cursor = cursorsFor(filtersQuery)[target - 1];
		goto(cursor || target <= 1 ? pageHref(target, cursor) : pageHref(1, undefined));
	}

	const allTasks = $derived(data.tasks.items);
	const firstRow = $derived((data.page - 1) * data.pageSize + 1);
	const lastRow = $derived(firstRow + data.tasks.items.length - 1);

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
</script>

<div class="mx-auto max-w-7xl space-y-6">
	<div class="flex flex-wrap items-center justify-between gap-4">
		<div class="min-w-0">
			<h1 class="heading-1">Submissions</h1>
			{#if data.total !== null}
				<p class="page-subtitle tabular-nums">
					{data.total.toLocaleString('en-US')}
					{data.total === 1 ? 'submission' : 'submissions'}
				</p>
			{/if}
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

	<SubmissionsTable tasks={allTasks} />

	{#if data.page > 1 || data.tasks.has_more}
		<div class="flex items-center justify-between gap-4 text-sm text-[var(--color-text-secondary)]">
			<span class="tabular-nums">
				{#if data.tasks.items.length > 0}
					{firstRow.toLocaleString('en-US')}–{lastRow.toLocaleString(
						'en-US'
					)}{#if data.total !== null}
						of {data.total.toLocaleString('en-US')}{/if}
				{/if}
			</span>
			<div class="flex items-center gap-2">
				<button
					type="button"
					onclick={previousPage}
					disabled={data.page <= 1}
					class="inline-flex h-9 items-center rounded-lg border border-[var(--color-border)] px-3 font-medium text-[var(--color-text-primary)] transition-colors hover:bg-[var(--color-bg-tertiary)] disabled:cursor-not-allowed disabled:opacity-40"
				>
					Previous
				</button>
				<button
					type="button"
					onclick={nextPage}
					disabled={!data.tasks.has_more}
					class="inline-flex h-9 items-center rounded-lg border border-[var(--color-border)] px-3 font-medium text-[var(--color-text-primary)] transition-colors hover:bg-[var(--color-bg-tertiary)] disabled:cursor-not-allowed disabled:opacity-40"
				>
					Next
				</button>
			</div>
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
