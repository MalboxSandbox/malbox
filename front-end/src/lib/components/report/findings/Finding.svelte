<script lang="ts">
	import { tick, untrack } from 'svelte';
	import { ICONS } from '#lib/report/findings/icons.ts';
	import type { FindingItem, FindingSet } from '#lib/report/findings/item.ts';
	import { kindCounts, listRows, once, shownItems } from '#lib/report/findings/rows.ts';
	import IncompleteBadge from '#lib/components/ui/IncompleteBadge.svelte';
	import StrokeIcon from '../processes/StrokeIcon.svelte';
	import Copy from './Copy.svelte';
	import FindingDetails from './FindingDetails.svelte';
	import FindingRows from './FindingRows.svelte';
	import { FindingState, getFindingLinks } from './state.svelte.ts';

	/**
	 * Files, Registry, Network or Detections: what one kind of finding holds,
	 * as a tree or a list, with the selected one beside it. The set says what
	 * the rows and details are; nothing here knows which kind it draws, so a
	 * new kind of finding needs only a set of its own.
	 */
	interface Props {
		set: FindingSet;
		/** Heading, with the set's count beside it. */
		label: string;
		/** What the findings are missing; null when nothing is. */
		incomplete?: string | null;
	}
	let { set, label, incomplete = null }: Props = $props();

	const view = untrack(() => new FindingState(set));
	const links = getFindingLinks();
	let root = $state<HTMLElement>();

	// The timeline can open what it lists here.
	$effect(() => links?.register(set));

	$effect(() => {
		// More of the report arrived and the open view is gone.
		if (!set.views.includes(view.view)) view.view = set.views[0];
	});

	const kinds = $derived(kindCounts(set, view));
	const shown = $derived(shownItems(set, view));
	const list = $derived(listRows(set, view));
	const picked = $derived(shown.find((i) => i.id === view.selected) ?? null);
	/** Follows the first finding until the user picks one or closes the details. */
	const auto = $derived(!picked && view.selected !== null);
	const selected = $derived(picked ?? (auto ? foremost(list.order) : null));
	const details = $derived(selected ? set.details(selected) : null);
	const tree = $derived(view.view === 'tree');
	const filtered = $derived(
		view.query.trim() !== '' || view.kind !== '' || (set.others && view.scope === 'all')
	);
	const bar = $derived(set.views.length > 1 || kinds.length > 0 || set.searchable || set.others);

	/** The finding to look at first: the worst, a rule match, else the top one. */
	function foremost(items: FindingItem[]): FindingItem | null {
		if (set.ranked && items.length) return items.reduce((a, b) => (b.rank < a.rank ? b : a));
		return items.find((i) => i.hit) ?? items[0] ?? null;
	}

	async function select(item: FindingItem | null) {
		view.selected = item?.id ?? null;
		if (!item) return;
		await tick();
		const row = [...(root?.querySelectorAll<HTMLElement>('[data-finding]') ?? [])].find(
			(el) => el.dataset.finding === item.id
		);
		row?.focus({ preventScroll: true });
		row?.scrollIntoView({ block: 'nearest' });
	}

	function onkeydown(e: KeyboardEvent) {
		if (e.key === 'Escape' && selected) {
			view.selected = null;
			return;
		}
		const step = { ArrowDown: 1, ArrowUp: -1 }[e.key];
		if (!step || !list.order.length) return;
		e.preventDefault();
		const at = selected ? list.order.findIndex((i) => i.id === selected.id) : -1;
		void select(list.order[Math.max(0, Math.min(list.order.length - 1, at + step))]);
	}

	// Another component asked for one of these findings.
	$effect(() => {
		const id = links?.requested(set.id);
		const item = id === undefined ? undefined : set.items.find((i) => i.id === id);
		if (!item) return;
		untrack(() => {
			links!.done(set.id);
			view.narrow({ scope: item.scope === 'other' ? 'all' : view.scope, kind: '', query: '' });
			root?.scrollIntoView({ block: 'start' });
			void select(item);
		});
	});
</script>

<div class="flex scroll-mt-6 flex-col gap-2.5" bind:this={root}>
	<div class="flex flex-wrap items-baseline gap-x-2 gap-y-1">
		<h3 class="heading-3">{label}</h3>
		<span class="text-[13px] text-[var(--color-text-secondary)]" aria-live="polite"
			>{set.count(shown, filtered)}</span
		>
		{#if incomplete}
			<span class="self-center"><IncompleteBadge reason={incomplete} /></span>
		{/if}
	</div>
	<div class="finding" class:flat={set.flat}>
		{#if bar}
			<div class="bar">
				{#if set.views.length > 1}
					<div class="segs" role="group" aria-label="View">
						{#each set.views as v (v)}
							<button
								type="button"
								class="seg"
								class:on={view.view === v}
								aria-pressed={view.view === v}
								onclick={() => (view.view = v)}>{v === 'tree' ? 'Tree' : 'List'}</button
							>
						{/each}
					</div>
				{/if}
				{#if kinds.length > 0}
					<div class="chips" role="group" aria-label="Show only">
						{#each kinds as k (k.id)}
							<button
								type="button"
								class="chip {k.tone ?? ''}"
								class:on={view.kind === k.id}
								aria-pressed={view.kind === k.id}
								onclick={() => view.narrow({ kind: view.kind === k.id ? '' : k.id })}
							>
								{#if k.icon}<StrokeIcon path={k.icon} width={1.75} />{/if}
								{k.label} <span class="n">{k.count}</span>
							</button>
						{/each}
					</div>
				{/if}
				{#if set.searchable}
					<label class="find">
						<StrokeIcon path={ICONS.search} />
						<input
							type="text"
							placeholder="Filter"
							aria-label="Filter {set.title.toLowerCase()}"
							value={view.query}
							oninput={(e) => view.narrow({ query: e.currentTarget.value })}
						/>
					</label>
				{/if}
				<div class="tools">
					<Copy
						class="tool"
						label="Copy list"
						size={15}
						text={once(shown, 'list')
							.map((i) => i.copy)
							.join('\n')}
					/>
					{#if set.others}
						<div class="segs" role="group" aria-label="Processes">
							{#each [['sample', 'Sample'], ['all', 'All processes']] as const as [id, name] (id)}
								<button
									type="button"
									class="seg"
									class:on={view.scope === id}
									aria-pressed={view.scope === id}
									onclick={() => view.narrow({ scope: id, kind: '' })}>{name}</button
								>
							{/each}
						</div>
					{/if}
				</div>
			</div>
		{/if}
		<div class="body" class:split={selected} class:auto>
			<!-- svelte-ignore a11y_no_noninteractive_element_interactions (arrow keys move between the row buttons inside) -->
			<div class="main" role="group" aria-label={set.title} {onkeydown}>
				{#if list.rows.length > 0}
					<FindingRows
						{set}
						{view}
						rows={list.rows}
						{selected}
						{tree}
						onpick={(item) => (view.selected = item.id !== picked?.id ? item.id : null)}
					/>
				{:else}
					<div class="none">
						{#if view.query || view.kind}
							<span>No matches</span>
							<button type="button" class="btn" onclick={() => view.narrow({ query: '', kind: '' })}
								>Clear filters</button
							>
						{:else}
							<span>Nothing by the sample itself</span>
						{/if}
					</div>
				{/if}
			</div>
			{#if details && selected}
				<aside aria-label="Details">
					{#key selected.id}
						<FindingDetails
							{details}
							flat={set.flat}
							onclose={() => (view.selected = null)}
							onpick={(id) => (view.selected = id)}
						/>
					{/key}
				</aside>
			{/if}
		</div>
	</div>
</div>

<style>
	.finding {
		--hair: color-mix(in srgb, var(--color-border) 60%, transparent);
		container-type: inline-size;
		overflow: clip;
		border: 1px solid var(--hair);
		border-radius: 12px;
		font-size: 13px;
		line-height: 18px;
		color: var(--color-text-primary);
	}
	.finding :global(:is(button, a, input):focus-visible) {
		outline: 2px solid var(--color-accent);
		outline-offset: 1px;
	}
	.bar {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 8px;
		padding: 10px 12px;
		border-bottom: 1px solid var(--hair);
	}
	.segs {
		display: flex;
		padding: 2px;
		border-radius: 8px;
		background: var(--color-bg-secondary);
	}
	.seg,
	.chip {
		padding: 0 10px;
		font-size: 12px;
		font-weight: 500;
		white-space: nowrap;
		color: var(--color-text-secondary);
	}
	.seg {
		height: 28px;
		border-radius: 6px;
	}
	.chips {
		display: flex;
		flex-wrap: wrap;
		gap: 2px;
	}
	.chip {
		display: inline-flex;
		align-items: center;
		gap: 6px;
		height: 32px;
		border-radius: 8px;
	}
	.chip.hit {
		color: #fca5a5;
	}
	.seg:hover,
	.chip:not(.hit):hover {
		color: var(--color-text-primary);
	}
	.seg.on,
	.chip.on {
		background: var(--color-bg-card);
		color: var(--color-text-primary);
	}
	.n {
		font-weight: 400;
		font-variant-numeric: tabular-nums;
	}
	.find {
		display: flex;
		flex: 1 1 140px;
		min-width: 90px;
		align-items: center;
		gap: 8px;
		height: 32px;
		padding: 0 10px;
		border-radius: 8px;
		background: var(--color-bg-secondary);
		color: var(--color-text-secondary);
	}
	.flat .find {
		order: -1;
		flex: 0 1 200px;
	}
	.find:focus-within {
		outline: 2px solid var(--color-accent);
	}
	.find input {
		width: 100%;
		min-width: 0;
		border: 0;
		outline: 0 !important;
		background: transparent;
		font-size: 12px;
		color: var(--color-text-primary);
	}
	.find input::placeholder {
		color: var(--color-text-secondary);
	}
	.tools {
		display: flex;
		align-items: center;
		gap: 8px;
		margin-left: auto;
	}
	.finding :global(.tool) {
		display: inline-flex;
		flex-shrink: 0;
		align-items: center;
		justify-content: center;
		width: 32px;
		height: 32px;
		border-radius: 8px;
		color: var(--color-text-secondary);
	}
	.finding :global(.tool:hover) {
		background: var(--color-bg-secondary);
		color: var(--color-text-primary);
	}
	.finding :global(.btn) {
		display: inline-flex;
		align-items: center;
		justify-content: center;
		gap: 6px;
		height: 32px;
		padding: 0 12px;
		border: 1px solid var(--color-border);
		border-radius: 8px;
		font-size: 12px;
		font-weight: 500;
		white-space: nowrap;
		color: var(--color-text-primary);
	}
	.finding :global(.btn:hover) {
		background: var(--color-bg-secondary);
	}
	.finding :global(.pill) {
		flex-shrink: 0;
		padding: 0 6px;
		border-radius: 6px;
		background: var(--color-bg-tertiary);
		font-size: 12px;
		line-height: 20px;
		font-weight: 500;
		white-space: nowrap;
		color: var(--color-text-secondary);
	}
	.main {
		min-width: 0;
		padding: 4px 8px 8px;
	}
	.none {
		display: flex;
		align-items: center;
		gap: 12px;
		padding: 16px 8px 12px;
		color: var(--color-text-secondary);
	}
	aside {
		min-width: 0;
	}
	@container (min-width: 820px) {
		.split {
			display: grid;
			grid-template-columns: minmax(0, 1fr) 326px;
		}
		aside {
			border-left: 1px solid var(--hair);
		}
	}
	/* Too narrow for both: details the user asked for take the list's place. */
	@container (max-width: 819px) {
		.split:not(.auto) .main,
		.auto aside {
			display: none;
		}
	}
	@container (max-width: 640px) {
		.find,
		.flat .find {
			order: 2;
			flex: 1 1 100%;
		}
		.chips {
			order: 3;
			flex-wrap: nowrap;
			width: 100%;
			overflow-x: auto;
			scrollbar-width: none;
		}
		.tools {
			order: 1;
		}
	}
</style>
