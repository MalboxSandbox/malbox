<script lang="ts">
	import type { Shape, Tone } from '#lib/report/findings/item.ts';
	import ProcessShape from '../processes/ProcessShape.svelte';
	import StrokeIcon from '../processes/StrokeIcon.svelte';

	/** The picture in front of a finding: an icon on a tinted tile, or a process's hexagon. */
	interface Props {
		icon?: string;
		shape?: Shape;
		tone?: Tone;
		/** Just the icon, for lists with one line per finding. */
		plain?: boolean;
		large?: boolean;
		title?: string;
	}
	let { icon, shape, tone = 'quiet', plain = false, large = false, title }: Props = $props();
</script>

{#if shape}
	<ProcessShape node={shape} size="small" />
{:else if icon}
	<span class="glyph {tone}" class:plain class:large {title}>
		<StrokeIcon path={icon} size={large ? 20 : 14} width={1.75} />
	</span>
{/if}

<style>
	.glyph {
		display: inline-flex;
		flex-shrink: 0;
		align-items: center;
		justify-content: center;
		width: 24px;
		height: 24px;
		border-radius: 6px;
		background: var(--glyph-bg, var(--color-bg-tertiary));
		color: var(--color-text-secondary);
	}
	.large {
		width: 40px;
		height: 40px;
		border-radius: 8px;
	}
	.accent {
		background: color-mix(in srgb, var(--color-accent) 16%, transparent);
		color: #8b9cfc;
	}
	.hit {
		background: color-mix(in srgb, var(--color-error) 16%, transparent);
		color: #fca5a5;
	}
	.warn {
		background: color-mix(in srgb, #f59e0b 16%, transparent);
		color: #fde68a;
	}
	.plain {
		width: 14px;
		background: none;
	}
</style>
