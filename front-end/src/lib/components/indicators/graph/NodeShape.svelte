<script lang="ts">
	import type { Classification } from '#lib/api/types.ts';
	import {
		HEXAGON,
		HEXAGON_RING,
		SQUARE,
		SQUARE_RING
	} from '#lib/components/report/processes/icons.ts';
	import { GLYPHS, type GlyphName } from '#lib/indicators/graph/glyphs.ts';

	/**
	 * A sample as a hexagon, anything else as a rounded square, with a faceted glyph
	 * of what it is. Colour is the verdict; blue is only the selection.
	 */
	interface Props {
		type: 'sample' | 'indicator';
		glyph: GlyphName;
		verdict: Classification | null;
		size: 'node' | 'centre' | 'panel' | 'mini';
		selected?: boolean;
		/** Greyed: common or one-off. Same size. */
		quiet?: boolean;
	}
	let { type, glyph, verdict, size, selected = false, quiet = false }: Props = $props();

	const hex = $derived(type === 'sample');
	const g = $derived(GLYPHS[glyph]);
	const tone = $derived(verdict === 'malicious' || verdict === 'suspicious' ? verdict : '');
</script>

<span class="shape {size} {tone}" class:selected class:quiet aria-hidden="true">
	<svg class="frame" viewBox="0 0 44 44">
		{#if size === 'centre'}
			<path class="outer" d={hex ? HEXAGON_RING : SQUARE_RING} />
		{/if}
		<path class="body" d={hex ? HEXAGON : SQUARE} />
		<path class="ring" d={hex ? HEXAGON_RING : SQUARE_RING} />
	</svg>
	<svg class="glyph" viewBox="0 0 20 20">
		<path d={g[0]} />
		<path d={g[1]} opacity=".5" />
		<path d={g[2]} opacity=".24" />
	</svg>
</span>

<style>
	.shape {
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
	}
	.node {
		--size: 28px;
		--glyph: 14px;
		--stroke: 2.3;
	}
	.centre {
		--size: 40px;
		--glyph: 20px;
		--stroke: 1.8;
	}
	.panel {
		--size: 36px;
		--glyph: 18px;
		--stroke: 1.8;
	}
	.mini {
		--size: 20px;
		--glyph: 11px;
		--stroke: 2.6;
	}
	.malicious {
		--fill: color-mix(in srgb, var(--color-error) 13%, var(--color-bg-secondary));
		--line: color-mix(in srgb, var(--color-error) 70%, transparent);
		color: #fca5a5;
	}
	.suspicious {
		--fill: color-mix(in srgb, #f59e0b 13%, var(--color-bg-secondary));
		--line: color-mix(in srgb, #f59e0b 65%, transparent);
		color: #fde68a;
	}
	.quiet:not(.selected) {
		--fill: color-mix(in srgb, var(--color-bg-secondary) 50%, var(--color-bg-primary));
		--line: color-mix(in srgb, var(--color-border) 65%, var(--color-bg-primary));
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
	.body {
		fill: var(--fill);
		stroke: var(--line);
		stroke-width: var(--stroke);
		transition:
			stroke 0.2s,
			fill 0.2s;
	}
	.outer {
		fill: none;
		stroke: var(--line);
		stroke-width: 1.3;
		transform: scale(1.12);
		transform-box: fill-box;
		transform-origin: center;
	}
	.ring {
		fill: none;
		stroke: var(--color-accent);
		stroke-width: 2.4;
		opacity: 0;
		transform: scale(0.82);
		transform-box: fill-box;
		transform-origin: center;
		transition:
			opacity 0.2s,
			transform 0.3s cubic-bezier(0.3, 1.5, 0.5, 1);
	}
	.selected .ring,
	:global(.gnode:focus-visible) .ring {
		opacity: 1;
		transform: none;
	}
	:global(.gnode:focus-visible) .ring {
		stroke: var(--color-accent-hover);
	}
	.glyph {
		position: relative;
		display: block;
		width: var(--glyph);
		height: var(--glyph);
		fill: var(--color-text-primary);
	}
	.malicious .glyph,
	.suspicious .glyph {
		fill: currentColor;
	}
	.quiet:not(.selected) .glyph {
		fill: var(--color-text-secondary);
		opacity: 0.75;
	}
	:global(.gnode:hover) .shape {
		filter: brightness(1.3);
	}
	@media (prefers-reduced-motion: reduce) {
		.shape * {
			transition: none;
		}
	}
</style>
