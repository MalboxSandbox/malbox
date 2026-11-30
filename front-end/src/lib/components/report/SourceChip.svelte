<script lang="ts">
	/** The plugin that produced a piece of the report, shown beside it. */
	interface Props {
		source: string;
		/** `chip` beside a heading, `inline` inside a line of text. */
		variant?: 'chip' | 'inline';
	}
	let { source, variant = 'chip' }: Props = $props();
</script>

<span
	title="Produced by the {source} plugin"
	class="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap text-xs text-[var(--color-text-secondary)] {variant ===
	'chip'
		? 'h-[22px] rounded-md bg-[var(--color-bg-secondary)] px-2'
		: ''}"
>
	<svg
		viewBox="0 0 24 24"
		fill="none"
		stroke="currentColor"
		stroke-width="2"
		stroke-linecap="round"
		stroke-linejoin="round"
		class="size-3 shrink-0"
		aria-hidden="true"
	>
		<path
			d="M15.39 4.39a1 1 0 0 0 1.68-.474 2.5 2.5 0 1 1 3.014 3.015 1 1 0 0 0-.474 1.68l1.683 1.682a2.414 2.414 0 0 1 0 3.414L19.61 15.39a1 1 0 0 1-1.68-.474 2.5 2.5 0 1 0-3.014 3.015 1 1 0 0 1 .474 1.68l-1.683 1.682a2.414 2.414 0 0 1-3.414 0L8.61 19.61a1 1 0 0 0-1.68.474 2.5 2.5 0 1 1-3.014-3.015 1 1 0 0 0 .474-1.68l-1.683-1.682a2.414 2.414 0 0 1 0-3.414L4.39 8.61a1 1 0 0 1 1.68.474 2.5 2.5 0 1 0 3.014-3.015 1 1 0 0 1-.474-1.68l1.683-1.682a2.414 2.414 0 0 1 3.414 0z"
		/>
	</svg>
	{source}
</span>
