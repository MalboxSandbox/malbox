<script lang="ts">
	import type { Classification } from '#lib/api/types.ts';

	interface Props {
		verdict: Classification | string | null | undefined;
		score?: number | null;
	}

	let { verdict, score = null }: Props = $props();

	const TONES: Record<string, string> = {
		malicious: 'bg-red-500/15 text-red-300',
		suspicious: 'bg-amber-500/15 text-amber-200',
		clean: 'bg-emerald-500/15 text-emerald-300'
	};

	const tone = $derived(
		(verdict && TONES[verdict]) ?? 'bg-[var(--color-bg-card)] text-[var(--color-text-secondary)]'
	);
	const label = $derived(verdict ? verdict.charAt(0).toUpperCase() + verdict.slice(1) : 'Unknown');
</script>

<span
	class="inline-flex h-5 shrink-0 items-center whitespace-nowrap rounded-full px-2 text-xs font-medium {tone}"
>
	{label}{#if score !== null && score !== undefined}&nbsp;{score}{/if}
</span>
