<script lang="ts">
	import type { TaskHit } from '#lib/api/types.ts';
	import { splitDateTime, taskStatusLabel } from '#lib/api/format.ts';
	import VerdictBadge from '#lib/components/report/VerdictBadge.svelte';

	interface Props {
		hits: TaskHit[];
	}

	let { hits }: Props = $props();

	function statusClasses(status: TaskHit['status']): string {
		if (status === 'completed') return 'bg-[var(--color-accent)]/20 text-[var(--color-accent)]';
		if (status === 'failed') return 'bg-red-500/20 text-red-300';
		if (status === 'canceled')
			return 'bg-[var(--color-text-secondary)]/20 text-[var(--color-text-secondary)]';
		return 'bg-amber-500/20 text-amber-200';
	}
</script>

<div class="overflow-hidden rounded-xl bg-[var(--color-bg-secondary)]">
	<div
		class="grid grid-cols-[80px_1fr_120px_140px_180px] gap-4 border-b border-[var(--color-border)] px-8 py-4"
	>
		<div class="text-sm font-medium text-[var(--color-text-secondary)]">ID</div>
		<div class="text-sm font-medium text-[var(--color-text-secondary)]">Target</div>
		<div class="text-sm font-medium text-[var(--color-text-secondary)]">Status</div>
		<div class="text-sm font-medium text-[var(--color-text-secondary)]">Verdict</div>
		<div class="text-sm font-medium text-[var(--color-text-secondary)]">Created</div>
	</div>

	{#if hits.length === 0}
		<div class="p-8 text-center text-sm text-[var(--color-text-secondary)]">No matching tasks.</div>
	{:else}
		{#each hits as hit (hit.id)}
			{@const dt = splitDateTime(hit.created)}
			<div
				class="grid grid-cols-[80px_1fr_120px_140px_180px] items-center gap-4 border-b border-[var(--color-border)] px-8 py-3 transition-colors last:border-b-0 hover:bg-[var(--color-bg-tertiary)]"
			>
				<div class="text-sm tabular-nums text-[var(--color-text-secondary)]">#{hit.id}</div>
				{#if hit.sha256}
					<a
						href="/samples/{hit.sha256}?run={hit.id}"
						class="min-w-0 truncate text-sm text-[var(--color-accent)] hover:underline"
						title={hit.target}
					>
						{hit.target}
					</a>
				{:else}
					<div class="min-w-0 truncate text-sm text-[var(--color-text-primary)]" title={hit.target}>
						{hit.target}
					</div>
				{/if}
				<div class="flex items-center">
					<span
						class="whitespace-nowrap rounded px-3 py-1 text-xs font-medium {statusClasses(
							hit.status
						)}"
					>
						{taskStatusLabel(hit.status)}
					</span>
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
