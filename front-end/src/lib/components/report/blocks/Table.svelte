<script lang="ts">
	import { SvelteSet } from 'svelte/reactivity';
	import type { Column } from '#lib/api/types.ts';
	import { contextmenu } from '#lib/actions/contextmenu.ts';
	import {
		PAGE_SIZE,
		formatCell,
		formatLocal,
		isHttpUrl,
		isTruncated,
		searchTexts,
		sortedOrder,
		visibleRows
	} from '#lib/report/table.ts';
	import { truncateWithTail } from '#lib/utils/truncate.ts';

	interface Props {
		columns: Column[];
		rows: Record<string, unknown>[];
		sortable?: boolean;
		searchable?: boolean;
	}
	let { columns, rows, sortable = false, searchable = false }: Props = $props();

	/** Tables this long wait for a pause in typing before filtering. */
	const DEBOUNCE_ROWS = 5000;

	let query = $state('');
	/** The search the rows are filtered by; trails `query` on long tables. */
	let appliedQuery = $state('');
	let sortKey = $state<string | null>(null);
	let sortDir = $state<'asc' | 'desc'>('asc');
	let page = $state(0);
	let copiedCell = $state<string | null>(null);
	const expanded = new SvelteSet<string>();
	let debounce: ReturnType<typeof setTimeout> | undefined;

	function onSearch() {
		clearTimeout(debounce);
		if (rows.length <= DEBOUNCE_ROWS) applySearch();
		else debounce = setTimeout(applySearch, 200);
	}

	function applySearch() {
		appliedQuery = query;
		page = 0;
	}

	async function copyCell(text: string, id: string) {
		if (window.getSelection()?.toString()) return;
		await navigator.clipboard.writeText(text);
		copiedCell = id;
		setTimeout(() => (copiedCell = null), 1500);
	}

	function toggleExpanded(e: MouseEvent, id: string) {
		e.stopPropagation();
		if (expanded.has(id)) expanded.delete(id);
		else expanded.add(id);
	}

	function toggleSort(k: string) {
		if (!sortable) return;
		if (sortKey === k) {
			sortDir = sortDir === 'asc' ? 'desc' : 'asc';
		} else {
			sortKey = k;
			sortDir = 'asc';
		}
		page = 0;
	}

	// Ascending order per column, kept until the rows change; descending is
	// its reverse, so flipping the direction does not sort again.
	const ascending = $derived.by(() => {
		void rows;
		return new Map<string, number[]>();
	});
	const order = $derived.by(() => {
		if (!sortable || sortKey == null) return null;
		const column = columns.find((c) => c.key === sortKey);
		if (!column) return null;
		let asc = ascending.get(column.key);
		if (!asc) {
			asc = sortedOrder(rows, column);
			ascending.set(column.key, asc);
		}
		return sortDir === 'asc' ? asc : asc.slice().reverse();
	});
	// Built on the first search only, then reused for every keystroke.
	const texts = $derived.by(() => searchTexts(rows, columns));
	const visible = $derived(visibleRows(order, () => texts, searchable ? appliedQuery : ''));

	const total = $derived(visible ? visible.length : rows.length);
	const pageCount = $derived(Math.max(1, Math.ceil(total / PAGE_SIZE)));
	const current = $derived(Math.min(page, pageCount - 1));
	const pageRows = $derived.by(() => {
		const start = current * PAGE_SIZE;
		const end = Math.min(start + PAGE_SIZE, total);
		const out: number[] = [];
		for (let i = start; i < end; i++) out.push(visible ? visible[i] : i);
		return out;
	});
	const numberFormat = new Intl.NumberFormat();
	const pagerLabel = $derived.by(() => {
		const from = numberFormat.format(current * PAGE_SIZE + 1);
		const to = numberFormat.format(Math.min((current + 1) * PAGE_SIZE, total));
		const filtered =
			total < rows.length ? ` (filtered from ${numberFormat.format(rows.length)})` : '';
		return `Rows ${from}–${to} of ${numberFormat.format(total)}${filtered}`;
	});

	const cellAlign = (type: string | undefined) =>
		type === 'number' || type === 'hex' ? 'text-right' : 'text-left';
	const cellFont = (type: string | undefined) =>
		type === 'mono' || type === 'hex' ? 'font-mono text-xs' : '';
	// Hex values and times stay on one line; long text breaks anywhere, and an
	// expanded cell keeps the value's own line breaks.
	const cellWrap = (type: Column['type'], open: boolean) =>
		type === 'hex' || type === 'datetime'
			? 'whitespace-nowrap'
			: isTruncated(type)
				? `break-all ${open ? 'whitespace-pre-wrap' : ''}`
				: '';
	const moreButton =
		'ml-1 text-xs text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)]';
	const pagerButton =
		'rounded px-2 py-1 transition-colors enabled:hover:bg-[var(--color-bg-tertiary)] enabled:hover:text-[var(--color-text-primary)] disabled:opacity-40';
</script>

<div class="max-w-full space-y-3 overflow-hidden">
	{#if searchable}
		<input
			type="search"
			bind:value={query}
			oninput={onSearch}
			placeholder="Search..."
			class="w-full max-w-xs rounded-lg bg-[var(--color-bg-tertiary)] px-3 py-1.5 text-sm text-[var(--color-text-primary)] placeholder:text-[var(--color-text-secondary)] focus:outline-none focus:ring-1 focus:ring-[var(--color-accent)]"
		/>
	{/if}

	<div class="max-h-[32rem] overflow-auto rounded-lg bg-[var(--color-bg-primary)]">
		<table class="w-full text-sm">
			<thead class="sticky top-0 z-10 bg-[var(--color-bg-primary)]">
				<tr class="text-xs uppercase text-[var(--color-text-secondary)]">
					{#each columns as c (c.key)}
						<th class="px-4 py-2.5 font-medium {cellAlign(c.type)}">
							{#if sortable}
								<button
									type="button"
									class="inline-flex items-center gap-1.5 transition-colors hover:text-[var(--color-text-primary)]"
									onclick={() => toggleSort(c.key)}
								>
									<span>{c.label}</span>
									<svg
										xmlns="http://www.w3.org/2000/svg"
										viewBox="0 0 16 16"
										fill="currentColor"
										class="size-3 transition-transform {sortKey === c.key
											? 'text-[var(--color-text-primary)]'
											: 'opacity-0'} {sortKey === c.key && sortDir === 'desc' ? 'rotate-180' : ''}"
									>
										<path
											fill-rule="evenodd"
											d="M8 3.5a.75.75 0 0 1 .75.75v6.19l2.72-2.72a.75.75 0 1 1 1.06 1.06l-4 4a.75.75 0 0 1-1.06 0l-4-4a.75.75 0 0 1 1.06-1.06l2.72 2.72V4.25A.75.75 0 0 1 8 3.5Z"
											clip-rule="evenodd"
										/>
									</svg>
								</button>
							{:else}
								{c.label}
							{/if}
						</th>
					{/each}
				</tr>
			</thead>
			<tbody>
				{#each pageRows as r (r)}
					{@const row = rows[r]}
					<tr
						class="border-t border-[var(--color-border)]/30 text-[var(--color-text-primary)] transition-colors hover:bg-[var(--color-bg-tertiary)]/40"
					>
						{#each columns as c (c.key)}
							{@const id = `${r}:${c.key}`}
							{@const value = row[c.key]}
							{@const formatted = formatCell(value, c.type)}
							{@const isOpen = expanded.has(id)}
							{@const parts =
								isTruncated(c.type) && !isOpen
									? truncateWithTail(formatted, 150, 15)
									: { head: formatted, tail: '', truncated: false }}
							{@const href =
								c.type === 'link' && typeof value === 'string' && isHttpUrl(value) ? value : null}
							<td
								class="px-4 py-2 {cellAlign(c.type)} {c.type === 'mono' || c.type === 'link'
									? 'min-w-48'
									: ''} cursor-copy"
								title={c.type === 'datetime' && value != null
									? (formatLocal(String(value)) ?? undefined)
									: undefined}
								onclick={() => copyCell(formatted, id)}
								use:contextmenu={{
									type: 'table-cell',
									value: formatted,
									metadata: { row, label: c.label }
								}}
							>
								<span
									class="transition-colors {cellFont(c.type)} {cellWrap(
										c.type,
										isOpen
									)} {copiedCell === id ? 'text-[var(--color-accent)]' : ''}"
								>
									{#if href}
										<!-- eslint-disable-next-line svelte/no-navigation-without-resolve -->
										<a
											{href}
											target="_blank"
											rel="noopener noreferrer"
											class="text-[var(--color-accent)] hover:underline"
											onclick={(e) => e.stopPropagation()}
											>{parts.head}{#if parts.truncated}…{parts.tail}{/if}</a
										>
										{#if parts.truncated || isOpen}
											<button
												type="button"
												class={moreButton}
												onclick={(e) => toggleExpanded(e, id)}
												>{isOpen ? 'show less' : 'show full'}</button
											>
										{/if}
									{:else if parts.truncated}
										{parts.head}<button
											type="button"
											title="Show the full value"
											aria-label="Show the full value"
											class="rounded px-0.5 text-[var(--color-text-secondary)] hover:bg-[var(--color-bg-tertiary)] hover:text-[var(--color-text-primary)]"
											onclick={(e) => toggleExpanded(e, id)}>…</button
										>{parts.tail}
									{:else}
										{parts.head}
										{#if isOpen}
											<button
												type="button"
												class={moreButton}
												onclick={(e) => toggleExpanded(e, id)}>show less</button
											>
										{/if}
									{/if}
								</span>
							</td>
						{/each}
					</tr>
				{/each}
				{#if total === 0}
					<tr>
						<td
							class="px-4 py-6 text-center text-[var(--color-text-secondary)]"
							colspan={columns.length}
						>
							{searchable && appliedQuery.trim() ? 'No matching rows.' : 'No rows.'}
						</td>
					</tr>
				{/if}
			</tbody>
		</table>
	</div>

	{#if total > PAGE_SIZE}
		<div
			class="flex flex-wrap items-center justify-between gap-2 text-xs text-[var(--color-text-secondary)]"
		>
			<span>{pagerLabel}</span>
			<span class="flex items-center gap-1">
				<button
					type="button"
					class={pagerButton}
					disabled={current === 0}
					onclick={() => (page = 0)}
					title="First page">«</button
				>
				<button
					type="button"
					class={pagerButton}
					disabled={current === 0}
					onclick={() => (page = current - 1)}
					title="Previous page">‹ Prev</button
				>
				<span class="px-1">Page {current + 1} of {numberFormat.format(pageCount)}</span>
				<button
					type="button"
					class={pagerButton}
					disabled={current >= pageCount - 1}
					onclick={() => (page = current + 1)}
					title="Next page">Next ›</button
				>
				<button
					type="button"
					class={pagerButton}
					disabled={current >= pageCount - 1}
					onclick={() => (page = pageCount - 1)}
					title="Last page">»</button
				>
			</span>
		</div>
	{/if}
</div>
