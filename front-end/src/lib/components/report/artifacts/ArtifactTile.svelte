<script lang="ts">
	import type { ArtifactGroup } from '#lib/artifacts/view.ts';

	interface Props {
		tag: string;
		group: ArtifactGroup | null;
		size?: 'xs' | 'sm' | 'md' | 'lg';
	}
	let { tag, group, size = 'md' }: Props = $props();

	const TONE: Record<ArtifactGroup, string> = {
		file: 'bg-[var(--color-accent)]/15 text-[#8b9cfc]',
		capture: 'bg-purple-400/15 text-purple-300',
		output: 'bg-[var(--color-bg-card)] text-[var(--color-text-secondary)]'
	};
	const SIZE = {
		xs: 'rounded px-1 py-px text-[9px]',
		sm: 'h-6 w-9 rounded-md text-[9px]',
		md: 'h-[30px] w-10 rounded-md text-[10px]',
		lg: 'size-10 rounded-lg text-[10px]'
	};
</script>

<span
	class="inline-flex shrink-0 items-center justify-center font-mono font-semibold leading-none {SIZE[
		size
	]} {TONE[group ?? 'output']}"
	aria-hidden="true">{tag}</span
>
