<script lang="ts">
	import { search } from '#lib/api/search.ts';
	import { formatBytes, truncateMiddle } from '#lib/api/format.ts';
	import { kindLabel } from '#lib/indicators/kinds.ts';
	import { clause, indicatorHref } from '#lib/search/query.ts';
	import { shortHash } from '#lib/search/names.ts';
	import { shortDate } from '#lib/search/time.ts';
	import { openIndicatorMenu } from '#lib/search/menu.ts';
	import CopyButton from '#lib/components/ui/CopyButton.svelte';
	import VerdictPill from './VerdictPill.svelte';
	import type { ResultHit, SampleHit } from '#lib/api/types.ts';

	interface Props {
		sha256: string;
		/** The sample hit when the caller already has it. */
		hit?: SampleHit | null;
		name?: string;
		/** Free text the user searched for, to show why the sample matched. */
		term?: string;
	}

	let { sha256, hit = null, name, term = '' }: Props = $props();

	let sample = $state<SampleHit | null>(null);
	let iocs = $state<{ kind: string; value: string }[]>([]);
	let ttps = $state<string[]>([]);
	let loading = $state(true);

	$effect(() => {
		const sha = sha256;
		const given = hit;
		let alive = true;
		loading = true;
		sample = given;
		void (async () => {
			const [s, r] = await Promise.allSettled([
				given
					? Promise.resolve(given)
					: search<SampleHit>(globalThis.fetch, 'samples', {
							q: clause('sha256', sha),
							limit: 1
						}).then((p) => p.items[0] ?? null),
				search<ResultHit>(globalThis.fetch, 'results', { q: clause('sha256', sha), limit: 50 })
			]);
			if (!alive) return;
			sample = s.status === 'fulfilled' ? s.value : null;
			// eslint-disable-next-line svelte/prefer-svelte-reactivity -- local computation variable
			const seen = new Set<string>();
			const found: { kind: string; value: string }[] = [];
			// eslint-disable-next-line svelte/prefer-svelte-reactivity -- local computation variable
			const techniques = new Set<string>();
			if (r.status === 'fulfilled') {
				for (const res of r.value.items) {
					for (const ind of res.indicators) {
						const key = `${ind.kind}|${ind.value}`;
						if (seen.has(key)) continue;
						seen.add(key);
						found.push(ind);
					}
					for (const t of res.ttps) techniques.add(t);
				}
			}
			iocs = found;
			ttps = [...techniques].sort();
			loading = false;
		})();
		return () => {
			alive = false;
		};
	});

	const plainTerm = $derived(/^[^\s:"()]+$/.test(term.trim()) ? term.trim().toLowerCase() : '');

	// Why it matched: the hashes and indicators that contain the searched text.
	const matched = $derived.by(() => {
		if (!plainTerm || !sample) return [];
		const out: { field: string; value: string }[] = [];
		for (const [field, v] of [
			['SHA256', sample.sha256],
			['SHA1', sample.sha1],
			['MD5', sample.md5]
		] as const) {
			if (v.toLowerCase().includes(plainTerm)) out.push({ field, value: v });
		}
		for (const ind of iocs) {
			if (ind.value.toLowerCase().includes(plainTerm))
				out.push({ field: kindLabel(ind.kind), value: ind.value });
			if (out.length >= 4) break;
		}
		return out;
	});

	const shownIocs = $derived(iocs.slice(0, 8));
</script>

<aside
	aria-label="Preview"
	class="flex min-w-0 flex-col gap-5 rounded-xl border border-[var(--color-border)]/60 p-5"
>
	<div class="flex flex-col gap-2.5">
		<div class="flex items-start gap-2">
			<h2
				class="min-w-0 flex-1 break-all text-base font-semibold text-[var(--color-text-primary)]"
				title={name}
			>
				{name ? truncateMiddle(name) : shortHash(sha256)}
			</h2>
			{#if sample}
				<span class="mt-0.5"><VerdictPill verdict={sample.verdict} score={sample.score} /></span>
			{/if}
		</div>
		<div class="flex gap-2">
			<a
				href="/samples/{sha256}"
				class="inline-flex h-8 items-center gap-1.5 rounded-lg bg-[var(--color-accent)] px-3 text-[13px] font-medium text-white transition-colors hover:bg-[var(--color-accent-hover)]"
			>
				Open report
				<svg
					class="h-3.5 w-3.5"
					viewBox="0 0 24 24"
					fill="none"
					stroke="currentColor"
					stroke-width="2"
					stroke-linecap="round"
					stroke-linejoin="round"
					aria-hidden="true"><path d="M7 17 17 7M7 7h10v10" /></svg
				>
			</a>
			<a
				href={indicatorHref('hash.sha256', sha256)}
				class="inline-flex h-8 items-center rounded-lg border border-[var(--color-border)] px-3 text-[13px] font-medium text-[var(--color-text-primary)] transition-colors hover:bg-[var(--color-bg-tertiary)]"
			>
				Pivot on hash
			</a>
		</div>
	</div>

	{#if sample}
		<dl class="grid grid-cols-[88px_minmax(0,1fr)] gap-x-3 gap-y-2 text-[13px]">
			<dt class="text-[var(--color-text-secondary)]">SHA256</dt>
			<dd class="flex min-w-0 items-center gap-1 text-[var(--color-text-primary)]">
				<span class="truncate" title={sample.sha256}>{shortHash(sample.sha256)}</span>
				<CopyButton value={sample.sha256} size="sm" />
			</dd>
			<dt class="text-[var(--color-text-secondary)]">MD5</dt>
			<dd class="truncate text-[var(--color-text-primary)]" title={sample.md5}>{sample.md5}</dd>
			<dt class="text-[var(--color-text-secondary)]">Type</dt>
			<dd class="truncate text-[var(--color-text-primary)]" title={sample.magic}>
				{sample.type ?? sample.magic}
			</dd>
			<dt class="text-[var(--color-text-secondary)]">Size</dt>
			<dd class="text-[var(--color-text-primary)]">{formatBytes(sample.size)}</dd>
			<dt class="text-[var(--color-text-secondary)]">First seen</dt>
			<dd class="text-[var(--color-text-primary)]">{shortDate(sample.created)}</dd>
			<dt class="text-[var(--color-text-secondary)]">Runs</dt>
			<dd class="text-[var(--color-text-primary)]">{sample.task_count}</dd>
		</dl>
	{/if}

	{#if matched.length > 0}
		<section class="flex flex-col gap-2">
			<h3 class="text-[13px] font-semibold text-[var(--color-text-primary)]">Why it matched</h3>
			{#each matched as m (m.field + m.value)}
				<div class="flex min-w-0 items-center gap-2 text-[13px]">
					<span class="w-[88px] shrink-0 text-[var(--color-text-secondary)]">{m.field}</span>
					<span
						class="min-w-0 truncate rounded bg-[var(--color-accent)]/20 px-1 text-[var(--color-text-primary)]"
						>{m.value}</span
					>
				</div>
			{/each}
		</section>
	{/if}

	<section class="flex flex-col gap-1">
		<div class="mb-1 flex items-baseline justify-between gap-2">
			<h3 class="text-[13px] font-semibold text-[var(--color-text-primary)]">Indicators</h3>
			{#if iocs.length > 0}
				<span class="text-xs text-[var(--color-text-secondary)]">Click one to pivot</span>
			{/if}
		</div>
		{#if loading}
			<p class="text-[13px] text-[var(--color-text-secondary)]">Loading…</p>
		{:else if iocs.length === 0}
			<p class="text-[13px] text-[var(--color-text-secondary)]">No indicators reported.</p>
		{:else}
			{#each shownIocs as ind (ind.kind + ind.value)}
				<div class="flex h-8 min-w-0 items-center gap-2 text-[13px]">
					<span
						class="inline-flex h-5 w-16 shrink-0 items-center justify-center truncate rounded-md bg-[var(--color-bg-card)] px-1 text-xs font-medium text-[var(--color-text-secondary)]"
						title={ind.kind}>{kindLabel(ind.kind)}</span
					>
					<a
						href={indicatorHref(ind.kind, ind.value)}
						class="min-w-0 flex-1 truncate text-[var(--color-text-primary)] hover:text-[var(--color-accent-hover)]"
						title={ind.value}>{ind.value}</a
					>
					<button
						type="button"
						aria-label="More actions for {ind.value}"
						onclick={(e) => openIndicatorMenu(e.currentTarget, ind.kind, ind.value)}
						class="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-[var(--color-text-secondary)] transition-colors hover:bg-[var(--color-bg-tertiary)] hover:text-[var(--color-text-primary)]"
					>
						<svg class="h-3.5 w-3.5" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"
							><circle cx="5" cy="12" r="1.8" /><circle cx="12" cy="12" r="1.8" /><circle
								cx="19"
								cy="12"
								r="1.8"
							/></svg
						>
					</button>
				</div>
			{/each}
			{#if iocs.length > shownIocs.length}
				<a
					href="/samples/{sha256}"
					class="pt-1 text-xs text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)]"
					>{iocs.length - shownIocs.length} more in the report</a
				>
			{/if}
		{/if}
	</section>

	{#if ttps.length > 0}
		<section class="flex flex-col gap-2">
			<h3 class="text-[13px] font-semibold text-[var(--color-text-primary)]">ATT&amp;CK</h3>
			<div class="flex flex-wrap gap-1.5">
				{#each ttps as t (t)}
					<a
						href={indicatorHref('ttp', t)}
						class="inline-flex h-6 items-center rounded-md bg-[var(--color-bg-card)] px-2 text-xs font-medium text-[var(--color-text-primary)] hover:text-[var(--color-accent-hover)]"
						>{t}</a
					>
				{/each}
			</div>
		</section>
	{/if}
</aside>
