<script lang="ts">
	import type { SampleHit } from '#lib/api/types.ts';
	import { splitDateTime } from '#lib/api/format.ts';
	import VerdictBadge from '#lib/components/report/VerdictBadge.svelte';

	interface Props {
		hits: SampleHit[];
	}

	let { hits }: Props = $props();
</script>

<div class="overflow-hidden rounded-xl bg-[var(--color-bg-secondary)]">
	<div
		class="grid grid-cols-[1fr_200px_140px_180px] gap-4 border-b border-[var(--color-border)] px-8 py-4"
	>
		<div class="text-sm font-medium text-[var(--color-text-secondary)]">SHA256</div>
		<div class="text-sm font-medium text-[var(--color-text-secondary)]">Type</div>
		<div class="text-sm font-medium text-[var(--color-text-secondary)]">Verdict</div>
		<div class="text-sm font-medium text-[var(--color-text-secondary)]">Created</div>
	</div>

	{#if hits.length === 0}
		<div class="p-8 text-center text-sm text-[var(--color-text-secondary)]">
			No matching samples.
		</div>
	{:else}
		{#each hits as hit (hit.id)}
			{@const dt = splitDateTime(hit.created)}
			<div
				class="grid grid-cols-[1fr_200px_140px_180px] items-center gap-4 border-b border-[var(--color-border)] px-8 py-3 transition-colors last:border-b-0 hover:bg-[var(--color-bg-tertiary)]"
			>
				<a
					href="/samples/{hit.sha256}"
					class="min-w-0 truncate font-mono text-sm text-[var(--color-accent)] hover:underline"
					title={hit.sha256}
				>
					{hit.sha256}
				</a>
				<div class="min-w-0 truncate text-sm text-[var(--color-text-primary)]" title={hit.magic}>
					{hit.type ?? '—'}
				</div>
				<div>
					<VerdictBadge classification={hit.verdict ?? undefined} size="sm" />
				</div>
				<div class="flex flex-col gap-1">
					<span class="text-sm font-medium text-[var(--color-text-primary)]">{dt.date}</span>
					<span class="text-sm text-[var(--color-text-secondary)]">{dt.time}</span>
				</div>
			</div>
		{/each}
	{/if}
</div>
