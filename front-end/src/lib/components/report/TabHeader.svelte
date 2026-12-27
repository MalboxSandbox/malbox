<script lang="ts">
	import type { Snippet } from 'svelte';

	/**
	 * Heading of a list tab (Artifacts, Indicators): the title, a count beside
	 * it, actions on the right and an optional line under it (`sub`), said
	 * once for every row below.
	 */
	interface Props {
		title: string;
		meta?: string | null;
		actions?: Snippet;
		sub?: Snippet;
	}
	let { title, meta = null, actions, sub }: Props = $props();
</script>

<div class="flex flex-col gap-1">
	<div class="flex flex-wrap items-baseline gap-x-2.5 gap-y-1">
		<h2 class="text-lg font-semibold leading-7 text-[var(--color-text-primary)]">{title}</h2>
		{#if meta}
			<span class="text-[13px] text-[var(--color-text-secondary)]" aria-live="polite">{meta}</span>
		{/if}
		{#if actions}
			<span class="ml-auto flex items-center gap-2 self-center">{@render actions()}</span>
		{/if}
	</div>
	{#if sub}
		<div
			class="flex flex-wrap items-center gap-1.5 pb-2 text-xs text-[var(--color-text-secondary)]"
		>
			{@render sub()}
		</div>
	{/if}
</div>
