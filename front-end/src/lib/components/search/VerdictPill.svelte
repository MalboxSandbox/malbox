<script lang="ts">
	import type { Classification } from '#lib/api/types.ts';
	import { hasVerdict, isDetection, verdictLabel } from '#lib/report/verdict.ts';

	/**
	 * A verdict pill; the score shows only with a real verdict, else "No
	 * verdict". With `incomplete` results, anything but a detection says so.
	 */
	interface Props {
		verdict: Classification | string | null | undefined;
		score?: number | null;
		incomplete?: boolean;
	}

	let { verdict, score = null, incomplete = false }: Props = $props();

	const TONES: Record<string, string> = {
		malicious: 'bg-red-500/15 text-red-300',
		suspicious: 'bg-amber-500/15 text-amber-200',
		clean: 'bg-emerald-500/15 text-emerald-300'
	};

	const qualified = $derived(incomplete && !isDetection(verdict));
	const tone = $derived(
		(!qualified && verdict && TONES[verdict]) ||
			'bg-[var(--color-bg-card)] text-[var(--color-text-secondary)]'
	);
	const real = $derived(hasVerdict(verdict) && !qualified);
</script>

<span
	class="inline-flex h-5 shrink-0 items-center whitespace-nowrap rounded-full px-2 text-xs font-medium {tone}"
>
	{verdictLabel(
		verdict,
		incomplete
	)}{#if real && score !== null && score !== undefined}&nbsp;{score}{/if}
</span>
