<script lang="ts">
	/** Thin progress bar; moves without a length while `percent` is unknown. */
	interface Props {
		percent: number | null;
	}
	let { percent }: Props = $props();
</script>

<span
	class="mt-1.5 block h-[3px] overflow-hidden rounded-sm bg-[var(--color-border)]"
	role="progressbar"
	aria-label="Progress"
	aria-valuemin="0"
	aria-valuemax="100"
	aria-valuenow={percent === null ? undefined : Math.round(percent)}
>
	<span
		class="block h-full rounded-sm bg-[var(--color-accent)] {percent === null
			? 'w-1/3 motion-safe:animate-pulse'
			: 'transition-[width]'}"
		style:width={percent === null ? undefined : `${percent}%`}
	></span>
</span>
