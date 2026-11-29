<script lang="ts">
	import type { FacetBucket } from '#lib/api/types.ts';

	interface Props {
		facets: Record<string, FacetBucket[]>;
		onSelect: (field: string, value: string) => void;
	}

	let { facets, onSelect }: Props = $props();

	const entries = $derived(Object.entries(facets).filter(([, buckets]) => buckets.length > 0));
</script>

<div class="space-y-4">
	{#each entries as [field, buckets] (field)}
		<div class="space-y-2 rounded-2xl bg-[var(--color-bg-secondary)] p-4">
			<h3 class="text-xs font-medium uppercase tracking-wide text-[var(--color-text-secondary)]">
				{field}
			</h3>
			<ul class="space-y-0.5">
				{#each buckets as bucket (bucket.value)}
					<li>
						<button
							type="button"
							onclick={() => onSelect(field, bucket.value)}
							class="flex w-full items-center justify-between gap-2 rounded-lg px-2 py-1.5 text-left text-sm text-[var(--color-text-primary)] transition-colors hover:bg-[var(--color-bg-tertiary)]"
						>
							<span class="min-w-0 truncate" title={bucket.value}>{bucket.value}</span>
							<span class="shrink-0 text-xs tabular-nums text-[var(--color-text-secondary)]"
								>{bucket.count}</span
							>
						</button>
					</li>
				{/each}
			</ul>
		</div>
	{:else}
		<p class="text-sm text-[var(--color-text-secondary)]">No facets for this query.</p>
	{/each}
</div>
