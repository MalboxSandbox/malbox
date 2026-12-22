<script lang="ts">
	import { formatTime, severityRank, type ProcessSeverity } from '#lib/report/processes.ts';
	import type { ProcessExplorer } from './explorer.svelte.ts';
	import { UI_ICONS } from './icons.ts';
	import StrokeIcon from './StrokeIcon.svelte';

	/** Steps through the run: every event is a tick, and the views follow the time. */
	interface Props {
		explorer: ProcessExplorer;
	}
	let { explorer }: Props = $props();

	const { end, events } = $derived(explorer.graph);
	/** More ticks than this run into each other. */
	const MAX_TICKS = 120;
	/** One tick per spot of the line, in the colour of the worst event there. */
	const ticks = $derived.by(() => {
		const out: { spot: number; time: number; severity: ProcessSeverity | null }[] = [];
		for (const e of events) {
			const spot = Math.floor((e.time / end) * MAX_TICKS);
			const last = out.at(-1);
			if (last?.spot !== spot) out.push({ spot, time: e.time, severity: e.severity });
			else if (severityRank(e.severity) > severityRank(last.severity)) last.severity = e.severity;
		}
		return out;
	});
	/** The thumb is 3px wide, so ticks sit inside that much less. */
	const left = (time: number) => `calc(${(time / end) * 100}% - ${(time / end) * 3 - 0.5}px)`;
	const BUTTON =
		'flex size-[30px] shrink-0 items-center justify-center rounded-md text-[var(--color-text-secondary)] transition-colors hover:bg-[var(--color-bg-card)] hover:text-[var(--color-text-primary)]';
</script>

<div
	class="flex h-[52px] items-center px-3.5 text-xs leading-[18px] text-[var(--color-text-secondary)]"
>
	<button
		type="button"
		class={BUTTON}
		title="Previous event"
		aria-label="Previous event"
		onclick={() => explorer.previous()}><StrokeIcon path={UI_ICONS.previous} /></button
	>
	<button
		type="button"
		class="{BUTTON} !text-[var(--color-text-primary)]"
		title={explorer.playing ? 'Pause' : 'Replay the run'}
		aria-label={explorer.playing ? 'Pause' : 'Replay the run'}
		onclick={() => explorer.play()}
		><StrokeIcon path={explorer.playing ? UI_ICONS.pause : UI_ICONS.play} /></button
	>
	<button
		type="button"
		class={BUTTON}
		title="Next event"
		aria-label="Next event"
		onclick={() => explorer.next()}><StrokeIcon path={UI_ICONS.next} /></button
	>

	<span class="ml-3.5">0s</span>
	<div class="relative mx-2.5 h-7 min-w-24 flex-[3_1_0]">
		<span class="absolute inset-x-0 top-[13px] h-0.5 rounded-full bg-[var(--color-bg-card)]"></span>
		<span
			class="absolute left-0 top-[13px] h-0.5 rounded-full bg-[var(--color-text-secondary)] transition-[width] duration-300 motion-reduce:transition-none"
			style="width: {(explorer.time / end) * 100}%"
		></span>
		{#each ticks as e (e.spot)}
			<span
				class="tick {e.severity ?? ''}"
				class:ahead={explorer.future(e.time)}
				style="left: {left(e.time)}"
			></span>
		{/each}
		<input
			type="range"
			class="track"
			aria-label="Time in the run"
			aria-valuetext={formatTime(explorer.time)}
			min="0"
			max={end}
			step="any"
			value={explorer.time}
			oninput={(e) => explorer.seek(Number(e.currentTarget.value))}
		/>
	</div>
	<span class="tabular-nums">{formatTime(end).slice(1)}</span>

	<span class="ml-6 flex min-w-0 flex-[2_1_0] gap-2.5 max-md:hidden">
		{#if explorer.event}
			<span class="shrink-0 font-medium tabular-nums text-[var(--color-text-primary)]"
				>{formatTime(explorer.event.time)}</span
			>
			<span class="truncate" title={explorer.event.label}>{explorer.event.label}</span>
		{/if}
	</span>
</div>

<style>
	.tick {
		position: absolute;
		top: 7px;
		width: 2px;
		height: 14px;
		border-radius: 1px;
		background: var(--color-text-secondary);
		transition:
			opacity 0.3s,
			transform 0.3s;
	}
	.tick.malicious {
		background: #f87171;
	}
	.tick.suspicious {
		background: #fbbf24;
	}
	.tick.ahead {
		opacity: 0.3;
		transform: scaleY(0.6);
	}
	.track {
		position: absolute;
		inset: 0;
		width: 100%;
		height: 100%;
		margin: 0;
		appearance: none;
		background: transparent;
		cursor: pointer;
	}
	.track::-webkit-slider-runnable-track {
		height: 100%;
		background: transparent;
	}
	.track::-webkit-slider-thumb {
		width: 3px;
		height: 28px;
		appearance: none;
		border: 0;
		border-radius: 2px;
		background: var(--color-text-primary);
	}
	.track::-moz-range-track {
		height: 100%;
		background: transparent;
	}
	.track::-moz-range-thumb {
		width: 3px;
		height: 28px;
		border: 0;
		border-radius: 2px;
		background: var(--color-text-primary);
	}
	.track:focus-visible {
		outline: 2px solid var(--color-accent);
		outline-offset: 3px;
		border-radius: 4px;
	}
	@media (prefers-reduced-motion: reduce) {
		.tick {
			transition: none;
		}
	}
</style>
