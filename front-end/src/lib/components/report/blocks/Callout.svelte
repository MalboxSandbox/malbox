<script lang="ts">
	import type { CalloutLevel } from '#lib/api/types.ts';

	interface Props {
		level: CalloutLevel;
		text: string;
	}

	let { level, text }: Props = $props();

	const TONE: Record<CalloutLevel, string> = {
		error: 'bg-red-500/10 text-red-200',
		warn: 'bg-amber-500/10 text-amber-200',
		success: 'bg-emerald-500/10 text-emerald-200',
		info: 'bg-sky-500/10 text-sky-200'
	};
	// Triangle for problems, circle-check for success, circle-i otherwise.
	const ICON: Record<CalloutLevel, string[]> = {
		error: [
			'm21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3',
			'M12 9v4',
			'M12 17h.01'
		],
		warn: [
			'm21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3',
			'M12 9v4',
			'M12 17h.01'
		],
		success: ['M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20z', 'm9 12 2 2 4-4'],
		info: ['M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20z', 'M12 16v-4', 'M12 8h.01']
	};
</script>

<div
	class="flex items-start gap-2.5 rounded-lg px-3.5 py-3 text-[13px] leading-5 {TONE[level] ??
		TONE.info}"
>
	<svg
		viewBox="0 0 24 24"
		fill="none"
		stroke="currentColor"
		stroke-width="2"
		stroke-linecap="round"
		stroke-linejoin="round"
		class="mt-0.5 size-4 shrink-0"
		aria-hidden="true"
	>
		{#each ICON[level] ?? ICON.info as d (d)}<path {d} />{/each}
	</svg>
	<span>{text}</span>
</div>
