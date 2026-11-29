<script lang="ts">
	import type { ResultHit } from '#lib/api/types.ts';
	import VerdictBadge from '#lib/components/report/VerdictBadge.svelte';
	import { kindLabel } from '#lib/indicators/kinds.ts';

	interface Props {
		hits: ResultHit[];
	}

	let { hits }: Props = $props();
</script>

<div class="overflow-hidden rounded-xl bg-[var(--color-bg-secondary)]">
	<div
		class="grid grid-cols-[minmax(0,1fr)_minmax(0,1fr)_110px_70px_minmax(0,1.5fr)_minmax(0,2fr)] gap-4 border-b border-[var(--color-border)] px-6 py-4"
	>
		<div class="text-sm font-medium text-[var(--color-text-secondary)]">Plugin</div>
		<div class="text-sm font-medium text-[var(--color-text-secondary)]">SHA256</div>
		<div class="text-sm font-medium text-[var(--color-text-secondary)]">Verdict</div>
		<div class="text-sm font-medium text-[var(--color-text-secondary)]">Source</div>
		<div class="text-sm font-medium text-[var(--color-text-secondary)]">Summary</div>
		<div class="text-sm font-medium text-[var(--color-text-secondary)]">Indicators</div>
	</div>

	{#if hits.length === 0}
		<div class="p-8 text-center text-sm text-[var(--color-text-secondary)]">
			No matching results.
		</div>
	{:else}
		{#each hits as hit (hit.id)}
			<div
				class="grid grid-cols-[minmax(0,1fr)_minmax(0,1fr)_110px_70px_minmax(0,1.5fr)_minmax(0,2fr)] items-center gap-4 border-b border-[var(--color-border)] px-6 py-3 transition-colors last:border-b-0 hover:bg-[var(--color-bg-tertiary)]"
			>
				<div class="min-w-0 truncate text-sm text-[var(--color-text-primary)]" title={hit.plugin}>
					{hit.plugin}
				</div>
				<a
					href="/samples/{hit.sha256}?run={hit.task_id}"
					class="min-w-0 truncate font-mono text-sm text-[var(--color-accent)] hover:underline"
					title={hit.sha256}
				>
					{hit.sha256}
				</a>
				<div>
					<VerdictBadge classification={hit.verdict ?? undefined} size="sm" />
				</div>
				<div class="text-sm capitalize text-[var(--color-text-secondary)]">{hit.source}</div>
				<div
					class="min-w-0 truncate text-sm text-[var(--color-text-primary)]"
					title={hit.summary ?? ''}
				>
					{hit.summary ?? '—'}
				</div>
				<div class="flex min-w-0 flex-wrap items-center gap-1">
					{#each hit.indicators.slice(0, 3) as ind, i (i)}
						<span
							class="max-w-full truncate rounded bg-[var(--color-bg-tertiary)] px-2 py-0.5 text-xs text-[var(--color-text-secondary)]"
							title="{ind.kind}: {ind.value}"
						>
							<span class="opacity-70">{kindLabel(ind.kind)}</span>
							{ind.value}
						</span>
					{:else}
						<span class="text-xs text-[var(--color-text-secondary)]">—</span>
					{/each}
					{#if hit.indicator_count > 3}
						<span class="text-xs text-[var(--color-text-secondary)]"
							>+{hit.indicator_count - 3}</span
						>
					{/if}
				</div>
			</div>
		{/each}
	{/if}
</div>
