<script lang="ts">
	import { shortDate } from '#lib/search/time.ts';

	interface Props {
		/** Daily buckets (non-empty days only), oldest first. */
		buckets: { start: string; count: number }[];
		days?: number;
		/** What one count is, for labels: "sample". */
		unit?: string;
	}

	let { buckets, days = 30, unit = 'sample' }: Props = $props();

	const dayKey = (d: Date) =>
		`${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;

	// One bar per local day ending today; days without matches draw a hairline.
	const bars = $derived.by(() => {
		// eslint-disable-next-line svelte/prefer-svelte-reactivity -- local computation variable
		const byDay = new Map<string, number>();
		for (const b of buckets) {
			const k = dayKey(new Date(b.start));
			byDay.set(k, (byDay.get(k) ?? 0) + b.count);
		}
		const today = new Date();
		const out: { key: string; label: string; count: number }[] = [];
		for (let i = days - 1; i >= 0; i--) {
			const d = new Date(today.getFullYear(), today.getMonth(), today.getDate() - i);
			const key = dayKey(d);
			out.push({
				key,
				label: i === 0 ? 'Today' : shortDate(d.toISOString()),
				count: byDay.get(key) ?? 0
			});
		}
		return out;
	});

	const max = $derived(Math.max(1, ...bars.map((b) => b.count)));
	const total = $derived(bars.reduce((n, b) => n + b.count, 0));
	const plural = (n: number) => `${n} ${unit}${n === 1 ? '' : 's'}`;
</script>

<div
	role="img"
	aria-label="{plural(total)} over the last {days} days"
	class="flex h-[72px] items-end gap-0.5 border-b border-[var(--color-border)]/60"
>
	{#each bars as b (b.key)}
		<span class="group relative flex h-full flex-1 items-end">
			<span
				class="block w-full {b.count
					? 'rounded-t bg-[var(--color-accent)] group-hover:bg-[var(--color-accent-hover)]'
					: 'h-0.5 rounded-sm bg-[var(--color-border)]/60'}"
				style={b.count ? `height: ${Math.max(8, Math.round((b.count / max) * 100))}%` : undefined}
			></span>
			<span
				class="pointer-events-none absolute bottom-[calc(100%+6px)] left-1/2 z-10 hidden -translate-x-1/2 whitespace-nowrap rounded-lg border border-[var(--color-border)] bg-[var(--color-bg-card)] px-2 py-1.5 text-xs text-[var(--color-text-primary)] group-hover:block"
				><span class="text-[var(--color-text-secondary)]">{b.label}</span> · {plural(b.count)}</span
			>
		</span>
	{/each}
</div>
<div class="flex justify-between pt-2 text-xs text-[var(--color-text-secondary)]">
	<span>{bars[0]?.label}</span><span>{bars[Math.floor(bars.length / 2)]?.label}</span><span
		>Today</span
	>
</div>
