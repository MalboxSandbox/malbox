<script lang="ts" module>
	import type { ArtifactKind } from '#lib/artifacts/browse.ts';
	import { ICONS } from '#lib/report/findings/icons.ts';

	const PACKAGE =
		'M11 21.73a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73zM12 22V12M3.29 7 12 12l8.71-5M7.5 4.27l9 5.15';
	const DOCUMENT =
		'M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7ZM14 2v4a2 2 0 0 0 2 2h4M10 9H8M16 13H8M16 17H8';
	const CAPTURE =
		'M6 19v-3M10 19v-3M14 19v-3M18 19v-3M8 11V9M16 11V9M12 11V9M2 15h20M2 7a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v1.1a2 2 0 0 0 0 3.837V17a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2v-5.1a2 2 0 0 0 0-3.837Z';

	/** Stroke icon of each kind of file. */
	export const KIND_ICON: Record<ArtifactKind, string> = {
		exe: ICONS.program,
		code: ICONS.script,
		document: DOCUMENT,
		archive: ICONS.archive,
		cert: ICONS.key,
		packed: PACKAGE,
		capture: CAPTURE,
		data: ICONS.text,
		output: ICONS.file,
		other: ICONS.file,
		image: ICONS.image
	};
</script>

<script lang="ts">
	import StrokeIcon from '../processes/StrokeIcon.svelte';

	/**
	 * A file's kind as an icon on a tile: blue for what the sample carried,
	 * grey for what only rides along, red when the file's analysis says malicious.
	 */
	interface Props {
		kind: ArtifactKind;
		hit?: boolean;
		size?: 24 | 28 | 40;
	}
	let { kind, hit = false, size = 28 }: Props = $props();

	const quiet = $derived(
		kind === 'packed' || kind === 'other' || kind === 'image' || kind === 'output'
	);
</script>

<span
	class="tile"
	class:quiet
	class:hit
	style="width: {size}px; height: {size}px; border-radius: {size >= 40 ? 10 : size >= 28 ? 8 : 6}px"
	aria-hidden="true"
>
	<StrokeIcon path={KIND_ICON[kind]} size={size >= 40 ? 20 : size >= 28 ? 15 : 13} width={1.75} />
</span>

<style>
	.tile {
		display: inline-flex;
		flex-shrink: 0;
		align-items: center;
		justify-content: center;
		background: color-mix(in srgb, var(--color-accent) 12%, transparent);
		color: #8b9cfc;
	}
	.quiet {
		background: var(--color-bg-card);
		color: var(--color-text-secondary);
	}
	.hit {
		background: rgb(248 113 113 / 0.12);
		color: #fca5a5;
	}
</style>
