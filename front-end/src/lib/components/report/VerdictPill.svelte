<script lang="ts">
	import type { Classification } from '#lib/api/types.ts';
	import { hasVerdict } from '#lib/report/verdict.ts';

	/**
	 * A verdict as a small pill: "Malicious 92". Without a real verdict it reads
	 * "No verdict" in grey and never shows a score.
	 */
	interface Props {
		classification: Classification | null;
		score?: number | null;
		/** Shown instead of the verdict, in grey (e.g. "Stored", "No result"). */
		label?: string;
	}
	let { classification, score = null, label }: Props = $props();

	const TONE: Partial<Record<Classification, string>> = {
		malicious: 'bg-red-500/15 text-red-300',
		suspicious: 'bg-amber-500/15 text-amber-200',
		clean: 'bg-emerald-500/15 text-emerald-300'
	};
	const tone = $derived(
		(!label && classification && TONE[classification]) ||
			'bg-[var(--color-bg-card)] text-[var(--color-text-secondary)]'
	);
	const text = $derived(
		label ??
			(hasVerdict(classification)
				? `${classification.charAt(0).toUpperCase()}${classification.slice(1)}${score !== null ? ` ${score}` : ''}`
				: 'No verdict')
	);
</script>

<span
	class="inline-flex h-5 shrink-0 items-center whitespace-nowrap rounded-full px-2 text-xs font-medium {tone}"
	>{text}</span
>
