<script lang="ts">
	import { CircleDashedIcon } from '@lucide/svelte';

	/** Marks results that some of the analysis is missing from: a run, or one section of its report. */
	interface Props {
		/** What is missing, for the tooltip and screen readers. */
		reason?: string;
	}
	let { reason }: Props = $props();
</script>

<span
	title={reason ?? 'Some of the analysis is missing'}
	class="inline-flex h-5 shrink-0 items-center gap-1 whitespace-nowrap rounded-md border border-dashed border-amber-400/50 px-1.5 text-xs font-medium text-amber-200"
>
	<CircleDashedIcon class="size-3 shrink-0" aria-hidden="true" />
	Incomplete{#if reason}<span class="sr-only">: {reason}</span>{/if}
</span>
