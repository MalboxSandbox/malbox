<script lang="ts">
	import { InfoIcon } from '@lucide/svelte';
	import type { DetonationEnd } from '#lib/api/types.ts';
	import { detonationNotice } from '#lib/jobs/outcomes.ts';

	/** How each of the run's detonations ended: a fact about the run, not a warning. */
	interface Props {
		/** `file` names what ran when it was not the sample itself. */
		ends: { id: number; file: string | null; end: DetonationEnd }[];
	}
	let { ends }: Props = $props();

	const SHOWN = 3;
	let unfolded = $state(false);
	const shown = $derived(unfolded ? ends : ends.slice(0, SHOWN));
</script>

<div
	class="mb-6 flex items-start gap-2.5 rounded-lg bg-[var(--color-bg-secondary)] px-4 py-3 text-[13px] leading-5 text-[var(--color-text-secondary)]"
>
	<InfoIcon class="mt-0.5 size-4 shrink-0" aria-hidden="true" />
	<div class="flex min-w-0 flex-col items-start gap-1">
		{#each shown as d (d.id)}
			<p class="break-words">
				{#if d.file}<span class="font-medium text-[var(--color-text-primary)]">{d.file}</span>{/if}
				{detonationNotice(d.end)}
			</p>
		{/each}
		{#if ends.length > SHOWN && !unfolded}
			<button
				type="button"
				onclick={() => (unfolded = true)}
				class="rounded font-medium text-[var(--color-text-primary)] hover:underline focus-visible:outline-2 focus-visible:outline-[var(--color-accent)]"
				>Show {ends.length - SHOWN} more</button
			>
		{/if}
	</div>
</div>
