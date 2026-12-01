<script lang="ts">
	import type { Identification } from '#lib/api/types.ts';

	interface Props {
		title: string;
		result: Identification;
	}

	let { title, result }: Props = $props();
</script>

<div class="space-y-3 rounded-xl border border-[var(--color-border)] p-4">
	<div class="flex items-baseline justify-between gap-3">
		<h3 class="text-sm font-semibold text-[var(--color-text-primary)]">{title}</h3>
		<span class="text-xs text-[var(--color-text-secondary)]">
			{result.trace.generation === 0 ? 'draft' : `generation ${result.trace.generation}`}
		</span>
	</div>
	<div class="font-mono text-lg text-[var(--color-accent)]">{result.artifact_type}</div>
	<div class="text-xs text-[var(--color-text-secondary)]">
		Decided by <span class="text-[var(--color-text-primary)]">{result.trace.decided_by}</span>
		· {result.trace.detail}
	</div>
	<div class="text-xs text-[var(--color-text-secondary)]">
		<div><span class="text-[var(--color-text-primary)]">MIME</span> {result.mime}</div>
		<div class="break-all">
			<span class="text-[var(--color-text-primary)]">libmagic</span>
			{result.description}
		</div>
	</div>
	<ol class="space-y-1 border-t border-[var(--color-border)] pt-3 text-xs">
		{#each result.trace.steps as step, i (i)}
			<li class="grid grid-cols-[110px_1fr] gap-2">
				<span class="font-medium text-[var(--color-text-secondary)]">{step.stage}</span>
				<span class="break-all text-[var(--color-text-primary)]">
					{step.outcome}
					{#if step.artifact_type}
						<span class="text-[var(--color-accent)]">→ {step.artifact_type}</span>
					{/if}
				</span>
			</li>
		{/each}
	</ol>
</div>
