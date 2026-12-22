<script lang="ts">
	import type { FindingKind, ProcessSeverity } from '#lib/report/processes.ts';
	import { FINDING_ICONS } from './icons.ts';
	import StrokeIcon from './StrokeIcon.svelte';

	/** What a process did, as a small tile: the icon says what, the colour how bad. */
	interface Props {
		kind: FindingKind;
		severity: ProcessSeverity | null;
		title?: string;
	}
	let { kind, severity, title }: Props = $props();
</script>

<span class="tile {severity ?? ''}" {title}>
	<StrokeIcon path={FINDING_ICONS[kind]} width={1.75} />
</span>

<style>
	.tile {
		display: inline-flex;
		flex-shrink: 0;
		width: 20px;
		height: 20px;
		align-items: center;
		justify-content: center;
		border-radius: 6px;
		background: var(--color-bg-card);
		color: var(--color-text-secondary);
	}
	.malicious {
		background: var(--proc-red-bg);
		color: var(--proc-red);
	}
	.suspicious {
		background: var(--proc-amber-bg);
		color: var(--proc-amber);
	}
</style>
