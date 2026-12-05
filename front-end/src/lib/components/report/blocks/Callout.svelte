<script lang="ts">
	import type { CalloutLevel } from '#lib/api/types.ts';

	interface Props {
		level: CalloutLevel;
		text: string;
	}

	let { level, text }: Props = $props();

	// `note` is a remark about the analysis itself, so it stays muted and
	// lighter than every level that reports a finding.
	const TONE: Record<CalloutLevel, string> = {
		error: 'bg-red-500/10 text-red-200 px-3.5 py-3 text-[13px]',
		warn: 'bg-amber-500/10 text-amber-200 px-3.5 py-3 text-[13px]',
		success: 'bg-emerald-500/10 text-emerald-200 px-3.5 py-3 text-[13px]',
		info: 'bg-sky-500/10 text-sky-200 px-3.5 py-3 text-[13px]',
		note: 'border border-dashed border-[var(--color-border)]/60 px-3 py-2 text-xs text-[var(--color-text-secondary)]'
	};
	// Triangle for problems, circle-check for success, circle-i for info, a
	// folded page for notes.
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
		info: ['M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20z', 'M12 16v-4', 'M12 8h.01'],
		note: [
			'M15 3H5a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V9z',
			'M15 3v6h6',
			'M7 13h6',
			'M7 17h10'
		]
	};
</script>

<div
	class="flex items-start gap-2.5 rounded-lg leading-5 {TONE[level] ?? TONE.info}"
	data-level={level}
>
	<svg
		viewBox="0 0 24 24"
		fill="none"
		stroke="currentColor"
		stroke-width="2"
		stroke-linecap="round"
		stroke-linejoin="round"
		class="shrink-0 {level === 'note' ? 'mt-1 size-3.5 opacity-70' : 'mt-0.5 size-4'}"
		aria-hidden="true"
	>
		{#each ICON[level] ?? ICON.info as d (d)}<path {d} />{/each}
	</svg>
	<span>{text}</span>
</div>
