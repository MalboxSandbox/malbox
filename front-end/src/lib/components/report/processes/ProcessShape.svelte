<script lang="ts">
	import type { ProcessNode } from '#lib/report/processes.ts';
	import { GLYPHS, HEXAGON, HEXAGON_RING, SQUARE, SQUARE_RING } from './icons.ts';

	/**
	 * A process as a hexagon, a network destination as a rounded square. Dashed
	 * when the sample did not start it, tinted by severity. `graph` and `row`
	 * change into each other smoothly, so a node can travel between the views.
	 */
	interface Props {
		node: Pick<ProcessNode, 'kind' | 'outside' | 'severity'>;
		size: 'graph' | 'row' | 'large' | 'small';
		selected?: boolean;
		/** Greyed: it did nothing of note. */
		quiet?: boolean;
		/** Drawn as a pile: it stands for several identical processes. */
		stacked?: boolean;
		/** Changes to play the replay's pulse. */
		pulse?: number;
	}
	let { node, size, selected = false, quiet = false, stacked = false, pulse = 0 }: Props = $props();

	const glyph = $derived(GLYPHS[node.kind]);
	const net = $derived(node.kind === 'net');
	const outline = $derived(net ? SQUARE : HEXAGON);
</script>

<span
	class="shape {size} {node.severity ?? ''}"
	class:selected
	class:quiet
	class:outside={node.outside}
>
	<svg class="frame" viewBox="0 0 44 44" aria-hidden="true">
		{#if stacked}
			<path class="plate back" d={outline} />
			<path class="plate" d={outline} />
		{/if}
		{#key pulse}
			{#if pulse}<path class="pulse" d={outline} />{/if}
		{/key}
		<path class="body" d={outline} />
		<path class="ring" d={net ? SQUARE_RING : HEXAGON_RING} />
	</svg>
	<svg class="glyph" viewBox="0 0 20 20" aria-hidden="true">
		<path d={glyph[0]} />
		<path d={glyph[1]} opacity=".5" />
		<path d={glyph[2]} opacity=".24" />
	</svg>
</span>

<style>
	.shape {
		--ease: cubic-bezier(0.3, 0.7, 0.2, 1);
		--fill: var(--color-bg-secondary);
		--line: var(--color-border);
		position: relative;
		display: flex;
		flex-shrink: 0;
		width: var(--size);
		height: var(--size);
		align-items: center;
		justify-content: center;
		color: var(--color-text-secondary);
		transition:
			width 0.5s var(--ease),
			height 0.5s var(--ease),
			filter 0.15s;
	}
	.graph {
		--size: 44px;
		--glyph: 22px;
		--stroke: 1.5;
		--dash: 4 3;
	}
	.large {
		--size: 36px;
		--glyph: 18px;
		--stroke: 1.8;
		--dash: 5 4;
	}
	.row {
		--size: 28px;
		--glyph: 16px;
		--stroke: 2.1;
		--dash: 6 4.5;
	}
	.small {
		--size: 24px;
		--glyph: 14px;
		--stroke: 1.9;
		--dash: 6 5;
	}
	.malicious {
		--fill: var(--proc-red-bg);
		--line: color-mix(in srgb, var(--color-error) 70%, transparent);
		color: var(--proc-red);
	}
	.suspicious {
		--fill: var(--proc-amber-bg);
		--line: color-mix(in srgb, #f59e0b 65%, transparent);
		color: var(--proc-amber);
	}
	.quiet:not(.selected) {
		--fill: var(--proc-quiet-bg);
		--line: var(--proc-quiet-line);
	}

	.frame {
		position: absolute;
		inset: 0;
		width: 100%;
		height: 100%;
		overflow: visible;
	}
	.frame path {
		stroke-linejoin: round;
	}
	.body,
	.plate {
		fill: var(--fill);
		stroke: var(--line);
		stroke-width: var(--stroke);
		transition:
			stroke-width 0.5s var(--ease),
			stroke 0.2s,
			fill 0.2s,
			transform 0.2s var(--ease);
	}
	.outside .body {
		stroke-dasharray: var(--dash);
	}
	.plate {
		transform: translateX(5px);
	}
	.plate.back {
		transform: translateX(10px);
	}
	/* The plates step out past the selection ring. */
	.selected .plate {
		stroke: color-mix(in srgb, var(--color-border) 80%, var(--color-text-primary));
		transform: translateX(9px);
	}
	.selected .plate.back {
		transform: translateX(15px);
	}
	.ring {
		fill: none;
		stroke: var(--color-accent);
		stroke-width: 2;
		opacity: 0;
		transform: scale(0.82);
		transform-box: fill-box;
		transform-origin: center;
		transition:
			opacity 0.2s,
			transform 0.3s cubic-bezier(0.3, 1.5, 0.5, 1);
	}
	.row .ring {
		stroke-width: 2.8;
	}
	.selected .ring,
	:global(.node:focus-visible) .ring {
		opacity: 1;
		transform: none;
	}
	:global(.node:focus-visible) .ring {
		stroke: var(--color-accent-hover);
	}
	.pulse {
		fill: none;
		stroke: currentColor;
		stroke-width: 1.5;
		opacity: 0;
		transform-box: fill-box;
		transform-origin: center;
		animation: pulse 0.8s ease-out;
	}
	@keyframes pulse {
		from {
			opacity: 0.9;
			transform: scale(1);
		}
		to {
			opacity: 0;
			transform: scale(2);
		}
	}

	.glyph {
		position: relative;
		display: block;
		flex-shrink: 0;
		width: var(--glyph);
		height: var(--glyph);
		fill: var(--color-text-primary);
		transition:
			width 0.5s var(--ease),
			height 0.5s var(--ease),
			opacity 0.2s,
			fill 0.2s;
	}
	.malicious .glyph,
	.suspicious .glyph {
		fill: currentColor;
	}
	.quiet:not(.selected) .glyph {
		fill: var(--color-text-secondary);
		opacity: 0.75;
	}
	:global(.node:hover) .quiet .glyph {
		opacity: 1;
	}
	@media (prefers-reduced-motion: reduce) {
		.shape,
		.shape * {
			transition: none;
			animation: none;
		}
	}
</style>
