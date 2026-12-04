<script lang="ts">
	import { searchFacets } from '#lib/api/search.ts';
	import type { FacetBucket, SearchFieldInfo, SearchIndex } from '#lib/api/types.ts';
	import { facetQuery, isComparison, type Filter } from '#lib/search/query.ts';
	import {
		DATE_PRESETS,
		INDICATOR_GROUPS,
		fieldLabel,
		railFacetFields,
		typedFilterFields,
		valueLabel
	} from '#lib/search/tabs.ts';

	interface Props {
		index: SearchIndex;
		/** Every field the tab's index has (from the search capabilities). */
		fields: SearchFieldInfo[];
		/** Counts already loaded with the results. */
		facets: Record<string, FacetBucket[]>;
		filters: Filter[];
		/** The tab's current query; counts opened later are dropped when it changes. */
		query: string;
		/** The typed search text, to count indicator values opened later. */
		text: string;
		windowDays: number | null;
		onToggle: (field: string, value: string) => void;
		onClear: (field: string) => void;
		/** Replaces the range filters (`>=`, `<=`, `>`…) on a field. */
		onRanges: (field: string, values: string[]) => void;
		onAdd: (field: string, value: string) => void;
	}

	let {
		index,
		fields,
		facets,
		filters,
		query,
		text,
		windowDays,
		onToggle,
		onClear,
		onRanges,
		onAdd
	}: Props = $props();

	const byName = $derived(new Map(fields.map((f) => [f.name, f])));
	const has = (name: string) => byName.has(name);

	/** Buckets for a field, with every enum value and every picked value listed. */
	function bucketsFor(field: string, source: FacetBucket[] | undefined): FacetBucket[] {
		const buckets = [...(source ?? [])];
		for (const v of byName.get(field)?.values ?? []) {
			if (!buckets.some((b) => b.value === v)) buckets.push({ value: v, count: 0 });
		}
		for (const f of filters) {
			if (f.field === field && !isComparison(f) && !buckets.some((b) => b.value === f.value)) {
				buckets.push({ value: f.value, count: 0 });
			}
		}
		return buckets;
	}

	const picked = (field: string) =>
		new Set(filters.filter((f) => f.field === field && !isComparison(f)).map((f) => f.value));

	const regular = $derived(railFacetFields(fields));

	// --- Score and date ranges.
	const rangeOf = (field: string, op: string) =>
		filters
			.find((f) => f.field === field && f.value.startsWith(op) && !f.value.startsWith(`${op}=`))
			?.value.slice(op.length) ?? '';
	const scoreMin = $derived(rangeOf('score', '>='));
	const scoreMax = $derived(rangeOf('score', '<='));
	const datePick = $derived(
		filters.find((f) => f.field === 'created' && isComparison(f))?.value ?? ''
	);

	function setScore(min: string, max: string) {
		const values: string[] = [];
		if (min.trim() !== '' && Number.isFinite(Number(min))) values.push(`>=${Number(min)}`);
		if (max.trim() !== '' && Number.isFinite(Number(max))) values.push(`<=${Number(max)}`);
		onRanges('score', values);
	}

	// --- Indicators: grouped by topic, each kind opened on demand.
	const indicatorKinds = $derived(fields.filter((f) => f.indicator).map((f) => f.name));
	const indicatorGroups = $derived.by(() => {
		// eslint-disable-next-line svelte/prefer-svelte-reactivity -- local computation variable
		const left = new Set(indicatorKinds);
		const out: { title: string; kinds: string[] }[] = [];
		for (const g of INDICATOR_GROUPS) {
			const kinds = [...left].filter(g.test);
			kinds.forEach((k) => left.delete(k));
			if (kinds.length) out.push({ title: g.title, kinds });
		}
		return out;
	});

	let openKinds = $state<Record<string, boolean>>({});
	let openGroups = $state<Record<string, boolean>>({});
	let lazy = $state<Record<string, FacetBucket[]>>({});
	let loading = $state<Record<string, boolean>>({});

	// Counts loaded on demand belong to one query; start over when it changes.
	$effect(() => {
		void query;
		lazy = {};
		loading = {};
	});

	const kindOpen = (k: string) =>
		openKinds[k] ?? (picked(k).size > 0 || (facets[k]?.length ?? 0) > 0);
	const groupOpen = (title: string, kinds: string[]) =>
		openGroups[title] ?? kinds.some((k) => picked(k).size > 0 || (facets[k]?.length ?? 0) > 0);

	async function toggleKind(k: string) {
		const open = !kindOpen(k);
		openKinds = { ...openKinds, [k]: open };
		if (!open || facets[k] || lazy[k] || loading[k]) return;
		loading = { ...loading, [k]: true };
		const q = query;
		try {
			// Like the groups loaded with the results: counted without this kind's own picks.
			const fq = facetQuery(text, filters, k, new Set(byName.keys()));
			const res = await searchFacets(globalThis.fetch, index, { q: fq, fields: [k], size: 8 });
			if (q === query) lazy = { ...lazy, [k]: res.facets[k] ?? [] };
		} catch {
			if (q === query) lazy = { ...lazy, [k]: [] };
		} finally {
			loading = { ...loading, [k]: false };
		}
	}

	// --- Add a filter: any other field with a typed value.
	const typed = $derived(typedFilterFields(fields));
	let addField = $state('');
	let addValue = $state('');
	$effect(() => {
		if (!typed.some((f) => f.name === addField)) addField = typed[0]?.name ?? '';
	});

	function submitAdd(e: SubmitEvent) {
		e.preventDefault();
		const v = addValue.trim();
		if (!addField || !v) return;
		onAdd(addField, v);
		addValue = '';
	}
</script>

{#snippet checkbox(on: boolean)}
	<span
		class="inline-flex h-4 w-4 shrink-0 items-center justify-center rounded border {on
			? 'border-[var(--color-accent)] bg-[var(--color-accent)]'
			: 'border-[var(--color-border)]'}"
	>
		{#if on}
			<svg
				class="h-2.5 w-2.5"
				viewBox="0 0 24 24"
				fill="none"
				stroke="#fff"
				stroke-width="4"
				stroke-linecap="round"
				stroke-linejoin="round"
				aria-hidden="true"><path d="M20 6 9 17l-5-5" /></svg
			>
		{/if}
	</span>
{/snippet}

{#snippet options(field: string, buckets: FacetBucket[])}
	{@const sel = picked(field)}
	{#each buckets as b (b.value)}
		{@const on = sel.has(b.value)}
		<button
			type="button"
			role="checkbox"
			aria-checked={on}
			onclick={() => onToggle(field, b.value)}
			class="flex h-[30px] w-full items-center gap-2.5 rounded-md px-2 text-left text-[13px] transition-colors hover:bg-[var(--color-bg-secondary)] {b.count ===
				0 && !on
				? 'text-[var(--color-text-secondary)]'
				: 'text-[var(--color-text-primary)]'}"
		>
			{@render checkbox(on)}
			<span class="min-w-0 flex-1 truncate" title={b.value}>{valueLabel(field, b.value)}</span>
			<span class="text-xs tabular-nums text-[var(--color-text-secondary)]">{b.count}</span>
		</button>
	{/each}
{/snippet}

{#snippet heading(label: string, field: string | null, active: boolean)}
	<div
		class="flex h-6 items-center justify-between px-2 text-xs font-medium text-[var(--color-text-secondary)]"
	>
		<span>{label}</span>
		{#if active && field}
			<button
				type="button"
				onclick={() => onClear(field)}
				class="hover:text-[var(--color-text-primary)]">Clear</button
			>
		{/if}
	</div>
{/snippet}

<aside aria-label="Filters" class="flex min-w-0 flex-col gap-5 pt-1">
	{#each regular as field (field)}
		{@const buckets = bucketsFor(field, facets[field])}
		<div role="group" aria-label={fieldLabel(field, index)} class="flex flex-col gap-0.5">
			{@render heading(fieldLabel(field, index), field, picked(field).size > 0)}
			{#if buckets.length === 0}
				<p class="px-2 py-1 text-xs text-[var(--color-text-secondary)]">None in these results</p>
			{:else}
				{@render options(field, buckets)}
			{/if}
		</div>
	{/each}

	{#if has('created')}
		<div role="radiogroup" aria-label={fieldLabel('created', index)} class="flex flex-col gap-0.5">
			{@render heading(fieldLabel('created', index), null, false)}
			{#each [['', 'Any time'], ...DATE_PRESETS] as [value, label] (value)}
				{@const on = datePick === value}
				<button
					type="button"
					role="radio"
					aria-checked={on}
					onclick={() => onRanges('created', value ? [value] : [])}
					class="flex h-[30px] w-full items-center gap-2.5 rounded-md px-2 text-left text-[13px] text-[var(--color-text-primary)] transition-colors hover:bg-[var(--color-bg-secondary)]"
				>
					<span
						class="h-4 w-4 shrink-0 rounded-full border {on
							? 'border-[5px] border-[var(--color-accent)]'
							: 'border-[var(--color-border)]'}"
					></span>
					<span class="min-w-0 flex-1 truncate">{label}</span>
				</button>
			{/each}
		</div>
	{/if}

	{#if has('score')}
		<div role="group" aria-label="Score" class="flex flex-col gap-1.5">
			{@render heading('Score', 'score', scoreMin !== '' || scoreMax !== '')}
			<div class="flex items-center gap-2 px-2">
				<label class="sr-only" for="score-min">Minimum score</label>
				<input
					id="score-min"
					type="number"
					min="0"
					max="100"
					placeholder="Min"
					value={scoreMin}
					onchange={(e) => setScore(e.currentTarget.value, scoreMax)}
					class="h-8 w-full min-w-0 rounded-md border border-[var(--color-border)] bg-[var(--color-bg-secondary)] px-2 text-[13px] text-[var(--color-text-primary)] placeholder:text-[var(--color-text-secondary)] focus:border-[var(--color-accent)] focus:outline-none"
				/>
				<span class="text-xs text-[var(--color-text-secondary)]">to</span>
				<label class="sr-only" for="score-max">Maximum score</label>
				<input
					id="score-max"
					type="number"
					min="0"
					max="100"
					placeholder="Max"
					value={scoreMax}
					onchange={(e) => setScore(scoreMin, e.currentTarget.value)}
					class="h-8 w-full min-w-0 rounded-md border border-[var(--color-border)] bg-[var(--color-bg-secondary)] px-2 text-[13px] text-[var(--color-text-primary)] placeholder:text-[var(--color-text-secondary)] focus:border-[var(--color-accent)] focus:outline-none"
				/>
			</div>
		</div>
	{/if}

	{#if indicatorGroups.length > 0}
		<div class="flex flex-col gap-1">
			{@render heading('Indicators', null, false)}
			{#each indicatorGroups as g (g.title)}
				{@const gOpen = groupOpen(g.title, g.kinds)}
				<div class="flex flex-col">
					<button
						type="button"
						aria-expanded={gOpen}
						onclick={() => (openGroups = { ...openGroups, [g.title]: !gOpen })}
						class="flex h-[30px] w-full items-center gap-2 rounded-md px-2 text-left text-[13px] font-medium text-[var(--color-text-primary)] transition-colors hover:bg-[var(--color-bg-secondary)]"
					>
						<svg
							class="h-3.5 w-3.5 shrink-0 text-[var(--color-text-secondary)] transition-transform {gOpen
								? 'rotate-90'
								: ''}"
							viewBox="0 0 24 24"
							fill="none"
							stroke="currentColor"
							stroke-width="2"
							stroke-linecap="round"
							stroke-linejoin="round"
							aria-hidden="true"><path d="m9 18 6-6-6-6" /></svg
						>
						<span class="min-w-0 flex-1 truncate">{g.title}</span>
						<span class="text-xs text-[var(--color-text-secondary)]">{g.kinds.length}</span>
					</button>
					{#if gOpen}
						<div class="flex flex-col pl-4">
							{#each g.kinds as k (k)}
								{@const kOpen = kindOpen(k)}
								<button
									type="button"
									aria-expanded={kOpen}
									onclick={() => toggleKind(k)}
									class="flex h-7 w-full items-center gap-2 rounded-md px-2 text-left text-[13px] text-[var(--color-text-secondary)] transition-colors hover:bg-[var(--color-bg-secondary)] hover:text-[var(--color-text-primary)]"
								>
									<svg
										class="h-3 w-3 shrink-0 transition-transform {kOpen ? 'rotate-90' : ''}"
										viewBox="0 0 24 24"
										fill="none"
										stroke="currentColor"
										stroke-width="2"
										stroke-linecap="round"
										stroke-linejoin="round"
										aria-hidden="true"><path d="m9 18 6-6-6-6" /></svg
									>
									<span class="min-w-0 flex-1 truncate">{fieldLabel(k)}</span>
									{#if picked(k).size > 0}
										<span class="text-xs tabular-nums text-[var(--color-accent-hover)]"
											>{picked(k).size}</span
										>
									{/if}
								</button>
								{#if kOpen}
									<div class="flex flex-col pb-1 pl-3">
										{#if loading[k]}
											<p class="px-2 py-1 text-xs text-[var(--color-text-secondary)]">Loading…</p>
										{:else}
											{@const buckets = bucketsFor(k, facets[k] ?? lazy[k])}
											{#if buckets.length === 0}
												<p class="px-2 py-1 text-xs text-[var(--color-text-secondary)]">
													None in these results
												</p>
											{:else}
												{@render options(k, buckets)}
											{/if}
										{/if}
									</div>
								{/if}
							{/each}
						</div>
					{/if}
				</div>
			{/each}
		</div>
	{/if}

	{#if typed.length > 0}
		<form onsubmit={submitAdd} class="flex flex-col gap-1.5">
			{@render heading('Add a filter', null, false)}
			<div class="flex flex-col gap-1.5 px-2">
				<label class="sr-only" for="add-field">Field</label>
				<select
					id="add-field"
					bind:value={addField}
					class="h-8 w-full rounded-md border border-[var(--color-border)] bg-[var(--color-bg-secondary)] px-2 text-[13px] text-[var(--color-text-primary)] focus:border-[var(--color-accent)] focus:outline-none"
				>
					{#each typed as f (f.name)}
						<option value={f.name}>{fieldLabel(f.name, index)}</option>
					{/each}
				</select>
				<div class="flex gap-1.5">
					<label class="sr-only" for="add-value">Value</label>
					<input
						id="add-value"
						bind:value={addValue}
						placeholder="Exact value"
						spellcheck="false"
						class="h-8 min-w-0 flex-1 rounded-md border border-[var(--color-border)] bg-[var(--color-bg-secondary)] px-2 text-[13px] text-[var(--color-text-primary)] placeholder:text-[var(--color-text-secondary)] focus:border-[var(--color-accent)] focus:outline-none"
					/>
					<button
						type="submit"
						disabled={!addValue.trim()}
						class="h-8 shrink-0 rounded-md border border-[var(--color-border)] px-2.5 text-[13px] font-medium text-[var(--color-text-primary)] transition-colors hover:bg-[var(--color-bg-tertiary)] disabled:cursor-not-allowed disabled:opacity-40"
						>Add</button
					>
				</div>
			</div>
		</form>
	{/if}

	{#if windowDays}
		<p class="px-2 text-xs text-[var(--color-text-secondary)]">
			Counts cover the last {windowDays} days
		</p>
	{/if}
</aside>
