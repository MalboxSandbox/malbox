<script lang="ts">
	import Icon from '#lib/components/ui/Icon.svelte';
	import type { ArtifactView } from '#lib/artifacts/view.ts';
	import { fileIcon, fileTint } from '#lib/report/fileIcons.ts';

	/** A file-type icon on a tile tinted by what kind of file it is. */
	interface Props {
		file: Pick<ArtifactView, 'tag' | 'type' | 'relation' | 'group'>;
		/** Tile size in px. */
		size?: 18 | 24 | 32 | 40 | 48;
	}
	let { file, size = 32 }: Props = $props();

	const glyph = $derived(
		size <= 18 ? 11 : size <= 24 ? 14 : size <= 32 ? 16 : size <= 40 ? 20 : 22
	);
	const radius = $derived(size >= 32 ? 'rounded-lg' : 'rounded-md');
</script>

<span
	class="flex shrink-0 items-center justify-center {radius} {fileTint(file.group)}"
	style="width: {size}px; height: {size}px"
	aria-hidden="true"
>
	<Icon
		path={fileIcon(file)}
		viewBox="0 0 24 24"
		fill="none"
		stroke="currentColor"
		strokeWidth={1.75}
		stroke-linecap="round"
		stroke-linejoin="round"
		style="width: {glyph}px; height: {glyph}px"
		class=""
	/>
</span>
