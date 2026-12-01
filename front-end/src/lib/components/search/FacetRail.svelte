<script lang="ts">
	import type { FacetBucket } from '#lib/api/types.ts';
	import type { Filter } from '#lib/search/query.ts';
	import { fieldLabel, valueLabel } from '#lib/search/tabs.ts';

	interface Props {
		fields: string[];
		facets: Record<string, FacetBucket[]>;
		filters: Filter[];
		windowDays: number | null;
		onToggle: (field: string, value: string) => void;
		onClear: (field: string) => void;
	}

	let { fields, facets, filters, windowDays, onToggle, onClear }: Props = $props();

	// Picked values stay listed even when the current results hold none of them.
	const groups = $derived(
		fields
			.map((field) => {
				const buckets = [...(facets[field] ?? [])];
				for (const f of filters) {
					if (f.field === field && !buckets.some((b) => b.value === f.value)) {
						buckets.push({ value: f.value, count: 0 });
					}
				}
				const picked = new Set(filters.filter((f) => f.field === field).map((f) => f.value));
				return { field, buckets, picked };
			})
			.filter((g) => g.buckets.length > 0)
	);
</script>

<aside aria-label="Filters" class="flex min-w-0 flex-col gap-5 pt-1">
	{#each groups as g (g.field)}
		<div role="group" aria-label={fieldLabel(g.field)} class="flex flex-col gap-0.5">
			<div
				class="flex h-6 items-center justify-between px-2 text-xs font-medium text-[var(--color-text-secondary)]"
			>
				<span>{fieldLabel(g.field)}</span>
				{#if g.picked.size > 0}
					<button
						type="button"
						onclick={() => onClear(g.field)}
						class="hover:text-[var(--color-text-primary)]">Clear</button
					>
				{/if}
			</div>
			{#each g.buckets as b (b.value)}
				{@const on = g.picked.has(b.value)}
				<button
					type="button"
					role="checkbox"
					aria-checked={on}
					onclick={() => onToggle(g.field, b.value)}
					class="flex h-[30px] w-full items-center gap-2.5 rounded-md px-2 text-left text-[13px] text-[var(--color-text-primary)] transition-colors hover:bg-[var(--color-bg-secondary)]"
				>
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
					<span class="min-w-0 flex-1 truncate" title={b.value}>{valueLabel(g.field, b.value)}</span
					>
					<span class="text-xs tabular-nums text-[var(--color-text-secondary)]">{b.count}</span>
				</button>
			{/each}
		</div>
	{:else}
		<p class="px-2 text-[13px] text-[var(--color-text-secondary)]">No filters for these results.</p>
	{/each}
	{#if windowDays}
		<p class="px-2 text-xs text-[var(--color-text-secondary)]">
			Counts cover the last {windowDays} days
		</p>
	{/if}
</aside>
