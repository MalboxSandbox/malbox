<script lang="ts">
	import type { Snippet } from 'svelte';

	/**
	 * Top row of a list tab (Artifacts, Indicators): a count, actions on the
	 * right and an optional line under it (`sub`), said once for every row
	 * below. The sample page names the open view as its h2 (visible while the
	 * sidebar's panel shows, for screen readers beside the tabs otherwise), so
	 * this row carries no heading of its own.
	 */
	interface Props {
		meta?: string | null;
		actions?: Snippet;
		sub?: Snippet;
	}
	let { meta = null, actions, sub }: Props = $props();
</script>

{#if meta || actions || sub}
	<div class="flex flex-col gap-1">
		{#if meta || actions}
			<div class="flex flex-wrap items-center gap-x-2.5 gap-y-1">
				{#if meta}
					<span class="text-[13px] text-[var(--color-text-secondary)]" aria-live="polite"
						>{meta}</span
					>
				{/if}
				{#if actions}
					<span class="ml-auto flex items-center gap-2">{@render actions()}</span>
				{/if}
			</div>
		{/if}
		{#if sub}
			<div
				class="flex flex-wrap items-center gap-1.5 pb-2 text-xs text-[var(--color-text-secondary)]"
			>
				{@render sub()}
			</div>
		{/if}
	</div>
{/if}
