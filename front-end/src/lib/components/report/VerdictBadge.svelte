<script lang="ts">
	import { classificationClasses } from './styles';
	import type { Classification, Confidence } from '#lib/api/types.ts';
	import { isDetection, verdictLabel } from '#lib/report/verdict.ts';

	interface Props {
		classification?: Classification | string;
		score?: number;
		confidence?: Confidence;
		size?: 'sm' | 'md';
		/** Some of the analysis is missing: anything but a detection says so. */
		incomplete?: boolean;
	}

	let { classification, score, confidence, size = 'md', incomplete = false }: Props = $props();

	const cls = $derived(
		classificationClasses(incomplete && !isDetection(classification) ? undefined : classification)
	);
	const padding = $derived(size === 'sm' ? 'px-2 py-0.5 text-xs' : 'px-3 py-1 text-sm');
</script>

<span
	class="inline-flex items-center gap-2 rounded-full font-medium leading-none {padding} {cls.pill}"
>
	<span class="h-2 w-2 rounded-full {cls.dot}"></span>
	<span>{verdictLabel(classification, incomplete)}</span>
	{#if score !== undefined}
		<span class="opacity-80">{score}/100</span>
	{/if}
	{#if confidence}
		<span class="opacity-70">· {confidence}</span>
	{/if}
</span>
