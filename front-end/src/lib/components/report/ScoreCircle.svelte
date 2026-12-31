<script lang="ts">
	import type { Classification } from '#lib/api/types.ts';
	import { hasVerdict, isDetection, verdictLabel } from '#lib/report/verdict.ts';

	/**
	 * The score ring. It fills only for a real verdict with a score; without one
	 * it stays an empty track with a dash (or a spinning arc while `analyzing`),
	 * so a missing verdict never reads as a score of 0.
	 */
	interface Props {
		score: number | null;
		classification?: Classification | string | null;
		/** The run is still going and there is no verdict yet. */
		analyzing?: boolean;
		/** Some of the analysis is missing: anything but a detection says so. */
		incomplete?: boolean;
		size?: number;
		showLabel?: boolean;
	}

	let {
		score,
		classification,
		analyzing = false,
		incomplete = false,
		size = 36,
		showLabel = true
	}: Props = $props();
	const scored = $derived(hasVerdict(classification) && score !== null);
	const clamped = $derived(scored ? Math.max(0, Math.min(100, score ?? 0)) : 0);

	const textColor = $derived.by(() => {
		if (incomplete && !isDetection(classification)) return 'text-[var(--color-text-secondary)]';
		switch (classification) {
			case 'malicious':
				return 'text-red-400';
			case 'suspicious':
				return 'text-amber-400';
			case 'clean':
				return 'text-emerald-400';
			default:
				return 'text-[var(--color-text-secondary)]';
		}
	});

	const label = $derived(
		analyzing && !hasVerdict(classification)
			? 'Analyzing'
			: verdictLabel(classification, incomplete)
	);

	// The ring runs from its inner edge out to the edge of the box, the same
	// for every state: about 71% of the radius on small rings, 73% on larger.
	const inner = $derived((size < 40 ? 0.71 : 0.73) * 50);
	const R = $derived((inner + 50) / 2);
	const SW = $derived(50 - inner);
	const arc = $derived(`${(2 * Math.PI * R * 0.22).toFixed(1)} ${(2 * Math.PI * R).toFixed(1)}`);
	const fontSize = $derived(`${Math.max(10, Math.min(24, Math.round(size * 0.31)))}px`);
	const glowRadius = $derived(`${Math.round(size * 0.12)}px`);

	const innerPct = $derived(((R - SW / 2) / 50) * 100);
	const outerPct = $derived(((R + SW / 2) / 50) * 100);

	const fillDeg = $derived((clamped / 100) * 360);

	const green = 'oklch(0.75 0.17 145)';
	const yellow = 'oklch(0.80 0.16 85)';
	const red = 'oklch(0.70 0.19 25)';

	let displayDeg = $state(0);

	$effect(() => {
		const target = fillDeg;
		const duration = 800;
		const startTime = performance.now();
		let frame: number;

		function tick(now: number) {
			const progress = Math.min((now - startTime) / duration, 1);
			const eased = 1 - Math.pow(1 - progress, 3);
			displayDeg = target * eased;
			if (progress < 1) {
				frame = requestAnimationFrame(tick);
			}
		}

		frame = requestAnimationFrame(tick);
		return () => cancelAnimationFrame(frame);
	});

	const conicBg = $derived.by(() => {
		const f = displayDeg;
		if (f <= 0) return 'transparent';
		const pct = (f / 360) * 100;
		let stops: string;
		if (pct <= 30) {
			stops = `${green} 0deg, ${green} ${f - 0.5}deg`;
		} else if (pct <= 60) {
			stops = `${green} 0deg, ${yellow} ${f - 0.5}deg`;
		} else {
			stops = `${green} 0deg, ${yellow} ${f * 0.5}deg, ${red} ${f - 0.5}deg`;
		}
		return `conic-gradient(from -90deg, ${stops}, transparent ${f + 0.5}deg)`;
	});

	const ringMask = $derived(
		`radial-gradient(circle farthest-side, transparent ${innerPct - 1}%, black ${innerPct + 1.5}%, black ${outerPct - 1.5}%, transparent ${outerPct + 1}%)`
	);

	const glowColor = $derived.by(() => {
		if (clamped <= 30) return 'oklch(0.75 0.17 145 / 0.3)';
		if (clamped <= 60) return 'oklch(0.80 0.16 85 / 0.3)';
		return 'oklch(0.70 0.19 25 / 0.35)';
	});
</script>

<div class="flex items-center gap-2">
	<div
		class="relative shrink-0"
		style="width: {size}px; height: {size}px;{scored
			? ` filter: drop-shadow(0 0 ${glowRadius} ${glowColor});`
			: ''}"
		role="img"
		aria-label={scored
			? `Score ${clamped} of 100${incomplete ? ', incomplete analysis' : ''}`
			: `${label}, no score`}
	>
		<svg viewBox="0 0 100 100" class="absolute inset-0 size-full" aria-hidden="true">
			<circle cx="50" cy="50" r={R} fill="none" stroke="oklch(0.22 0.005 270)" stroke-width={SW} />
		</svg>

		{#if clamped > 0}
			<div
				class="absolute inset-0 rounded-full"
				style="background: {conicBg}; mask: {ringMask}; -webkit-mask: {ringMask};"
			></div>
		{/if}

		{#if !scored && analyzing}
			<svg
				viewBox="0 0 100 100"
				class="absolute inset-0 size-full motion-safe:animate-spin"
				aria-hidden="true"
			>
				<circle
					cx="50"
					cy="50"
					r={R}
					fill="none"
					stroke="var(--color-accent)"
					stroke-width={SW}
					stroke-linecap="round"
					stroke-dasharray={arc}
				/>
			</svg>
		{/if}

		<div class="absolute inset-0 flex items-center justify-center" aria-hidden="true">
			{#if scored}
				<span
					class="font-bold leading-none text-[var(--color-text-primary)]"
					style="font-size: {fontSize};"
				>
					{clamped}
				</span>
			{:else if !analyzing}
				<span
					class="font-bold leading-none text-[var(--color-text-secondary)]"
					style="font-size: {fontSize};"
				>
					–
				</span>
			{/if}
		</div>
	</div>
	{#if showLabel}
		<span class="text-sm font-medium {textColor}">{label}</span>
	{/if}
</div>
