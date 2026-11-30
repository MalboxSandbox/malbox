<script lang="ts">
	import type { Snippet } from 'svelte';
	import SourceChip from './SourceChip.svelte';

	/**
	 * One section of a report tab: a heading row (title, a short meta line, the
	 * producing plugin, actions) over its content. `id` is the element id
	 * without the `section-` prefix the sidebar scrolls to.
	 */
	interface Props {
		id: string;
		title: string;
		meta?: string | null;
		source?: string | null;
		actions?: Snippet;
		children: Snippet;
	}
	let { id, title, meta = null, source = null, actions, children }: Props = $props();
</script>

<section id="section-{id}" class="flex scroll-mt-6 flex-col gap-4">
	<div class="flex flex-wrap items-baseline gap-x-2.5 gap-y-1">
		<h2 class="text-lg font-semibold leading-7 text-[var(--color-text-primary)]">{title}</h2>
		{#if meta}
			<span class="text-[13px] text-[var(--color-text-secondary)]">{meta}</span>
		{/if}
		{#if source || actions}
			<span class="ml-auto flex items-center gap-3 self-center">
				{#if source}<SourceChip {source} />{/if}
				{@render actions?.()}
			</span>
		{/if}
	</div>
	{@render children()}
</section>
