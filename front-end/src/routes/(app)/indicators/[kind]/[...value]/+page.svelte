<script lang="ts">
	import { formatBytes, truncateMiddle } from '#lib/api/format.ts';
	import { kindLabel } from '#lib/indicators/kinds.ts';
	import { indicatorHref, searchHref } from '#lib/search/query.ts';
	import { shortHash } from '#lib/search/names.ts';
	import { relativeTime, relativeTimeInline, shortDate } from '#lib/search/time.ts';
	import { openIndicatorMenu } from '#lib/search/menu.ts';
	import { pivotTrail } from '#lib/search/history.svelte.ts';
	import { TTP_KIND } from '#lib/search/relations.ts';
	import { _RELATION_RESULTS } from './+page.ts';
	import { invalidate } from '$app/navigation';
	import { getIndicatorHistory, lookupIndicator, refreshIndicator } from '#lib/api/indicators.ts';
	import { isApiError } from '#lib/api/errors.ts';
	import { auth } from '#lib/stores/auth.svelte.ts';
	import { toasts } from '#lib/stores/toasts.svelte.ts';
	import CopyButton from '#lib/components/ui/CopyButton.svelte';
	import VerdictPill from '#lib/components/search/VerdictPill.svelte';
	import ActivityBars from '#lib/components/search/ActivityBars.svelte';
	import ReportSection from '#lib/components/report/ReportSection.svelte';
	import IndicatorGraph from '#lib/components/indicators/graph/IndicatorGraph.svelte';
	import { indicatorGraph } from '#lib/indicators/graph/model.ts';
	import type { EnrichmentHistoryEntry } from '#lib/api/types.ts';
	import type { PageData } from './$types';

	interface Props {
		data: PageData;
	}

	let { data }: Props = $props();

	type Tab = 'relations' | 'graph' | 'samples' | 'findings';
	let tab = $state<Tab>('relations');

	$effect(() => {
		void data.value;
		tab = 'relations';
	});

	const tagOf = (kind: string) => (kind === TTP_KIND ? 'ATT&CK' : kindLabel(kind));
	const nameOf = (sha: string) => {
		const name = data.names.get(sha);
		return name ? truncateMiddle(name) : shortHash(sha);
	};

	const verdicts = $derived(
		Object.fromEntries((data.facets?.facets.verdict ?? []).map((b) => [b.value, b.count]))
	);
	const worst = $derived(
		verdicts.malicious
			? 'malicious'
			: verdicts.suspicious
				? 'suspicious'
				: verdicts.clean
					? 'clean'
					: null
	);
	const buckets = $derived(data.histogram?.buckets ?? []);
	const firstSeen = $derived(buckets[0]?.start ?? null);
	const lastSeen = $derived(data.samples.items[0]?.created ?? buckets.at(-1)?.start ?? null);
	const sampleTotal = $derived(data.samples.total.value);
	const totalPrefix = (t: { relation: string }) => (t.relation === 'gte' ? '≥' : '');
	const relationCount = $derived(data.relations.reduce((n, g) => n + g.items.length, 0));
	const unitLabel = (n: number) => `${data.relationUnit}${n === 1 ? '' : 's'}`;

	const seenSummary = $derived.by(() => {
		if (sampleTotal === 0) return 'Not seen in any sample yet.';
		let line = `Seen in ${totalPrefix(data.samples.total)}${sampleTotal} ${sampleTotal === 1 ? 'sample' : 'samples'}`;
		if (verdicts.malicious) line += ` (${verdicts.malicious} malicious)`;
		const first = firstSeen ? shortDate(firstSeen) : null;
		const last = lastSeen ? relativeTimeInline(lastSeen) : null;
		if (first && first === last) line += `, on ${first}`;
		else {
			if (first) line += `, first seen ${first}`;
			if (last) line += `, last seen ${last}`;
		}
		return `${line}.`;
	});

	const relationNote = $derived.by(() => {
		const parts = [
			data.relationUnit === 'sample'
				? 'Other indicators reported in the same samples, by how many of them report each.'
				: 'Other indicators reported in the same findings you can see, by how many of them report each.'
		];
		if (data.relationWindowDays) {
			parts.push(`Counts cover the last ${data.relationWindowDays} days.`);
		}
		if (data.results.total.value > data.results.items.length) {
			parts.push(
				`ATT&CK techniques and custom indicators are counted in the ${_RELATION_RESULTS} most recent findings.`
			);
		}
		return parts.join(' ');
	});
	const windowDays = $derived(data.histogram?.window_days ?? data.facets?.window_days ?? null);
	const trail = $derived(pivotTrail.items.length > 1 ? pivotTrail.items : []);

	const stats = $derived([
		{ label: 'Samples', value: `${totalPrefix(data.samples.total)}${sampleTotal}` },
		{ label: 'Malicious', value: String(verdicts.malicious ?? 0) },
		{ label: 'Suspicious', value: String(verdicts.suspicious ?? 0) },
		{ label: 'Findings', value: `${totalPrefix(data.results.total)}${data.results.total.value}` },
		{ label: 'First seen', value: firstSeen ? shortDate(firstSeen) : '—' },
		{ label: 'Last seen', value: lastSeen ? relativeTime(lastSeen) : '—' }
	]);

	const tabs = $derived([
		{ id: 'relations' as const, label: 'Relations', count: relationCount as number | null },
		...(data.kind === TTP_KIND ? [] : [{ id: 'graph' as const, label: 'Graph', count: null }]),
		{ id: 'samples' as const, label: 'Samples', count: sampleTotal },
		{ id: 'findings' as const, label: 'Findings', count: data.results.total.value }
	]);

	const verdictColor: Record<string, string> = {
		malicious: 'text-red-400',
		suspicious: 'text-amber-400',
		clean: 'text-emerald-400'
	};

	// ---- stored intelligence (indicator connectors' answers) ----
	const entity = $derived(data.entity);

	// The graph: samples by how they reported it, its name's family, connectors, and what came along.
	const graph = $derived(
		indicatorGraph({
			kind: data.kind,
			value: data.value,
			verdict: data.entity?.verdict ?? worst,
			score: data.entity?.score ?? null,
			samples: data.samples.items,
			sampleTotal,
			findings: data.results.items,
			names: data.names,
			seenWith: data.relations,
			unit: data.relationUnit,
			related: data.entity?.related ?? []
		})
	);
	const headerVerdict = $derived(entity?.verdict ?? worst);
	const intelKind = $derived(data.kind !== TTP_KIND);
	const canLookup = $derived(intelKind && auth.can('indicator:lookup'));
	const pending = $derived(entity?.pending ?? []);
	const showLookup = $derived(
		!entity || (entity.enrichments.length === 0 && entity.pending.length === 0)
	);
	let busy = $state(false);

	// Queued lookups finish in the background: reload until none is left.
	$effect(() => {
		if (pending.length === 0) return;
		const timer = setInterval(() => void invalidate('malbox:indicator'), 3000);
		return () => clearInterval(timer);
	});

	function failure(err: unknown): string {
		if (!isApiError(err)) return err instanceof Error ? err.message : 'Lookup failed';
		const fields = Object.values(err.fieldErrors ?? {}).flat();
		return err.status === 422 && fields.length > 0 ? fields.join('; ') : err.message;
	}

	async function lookUp() {
		busy = true;
		try {
			if (showLookup) await lookupIndicator(fetch, { kind: data.kind, value: data.value });
			else if (entity) await refreshIndicator(fetch, entity.id);
			await invalidate('malbox:indicator');
		} catch (err) {
			toasts.push({ kind: 'error', message: failure(err) });
		} finally {
			busy = false;
		}
	}

	type HistoryState = EnrichmentHistoryEntry[] | 'loading' | 'error';
	let history = $state<Record<string, HistoryState>>({});
	$effect(() => {
		void entity?.id;
		history = {};
	});

	async function loadHistory(connector: string, open: boolean) {
		if (!open || !entity || (history[connector] && history[connector] !== 'error')) return;
		const id = entity.id;
		history[connector] = 'loading';
		try {
			const rows = await getIndicatorHistory(fetch, id, { connector });
			if (entity?.id === id) history[connector] = rows;
		} catch {
			if (entity?.id === id) history[connector] = 'error';
		}
	}

	const ANSWER_LABELS: Record<string, string> = {
		found: 'Found',
		not_found: 'Not found',
		failed: 'Failed'
	};
</script>

<div class="mx-auto flex max-w-7xl flex-col gap-6">
	<div class="flex flex-col gap-3">
		{#if trail.length > 0}
			<nav
				aria-label="Your path"
				class="flex flex-wrap items-center gap-1 text-[13px] text-[var(--color-text-secondary)]"
			>
				<span class="mr-1">Your path</span>
				{#each trail as step, i (step.key)}
					{#if i > 0}
						<svg class="h-3.5 w-3.5" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true"
							><path
								fill-rule="evenodd"
								d="M7.21 14.77a.75.75 0 0 1 .02-1.06L11.168 10 7.23 6.29a.75.75 0 1 1 1.04-1.08l4.5 4.25a.75.75 0 0 1 0 1.08l-4.5 4.25a.75.75 0 0 1-1.06-.02Z"
								clip-rule="evenodd"
							/></svg
						>
					{/if}
					{@const last = i === trail.length - 1}
					<a
						href={step.href}
						aria-current={last ? 'page' : undefined}
						class="inline-flex h-[26px] max-w-[280px] items-center gap-1.5 rounded-md px-2 text-[var(--color-text-primary)] transition-colors {last
							? 'bg-[var(--color-bg-card)]'
							: 'hover:bg-[var(--color-bg-tertiary)]'}"
					>
						<span class="shrink-0 text-xs text-[var(--color-text-secondary)]">{step.tag}</span>
						<span class="truncate">{step.label}</span>
					</a>
				{/each}
			</nav>
		{/if}

		<header class="flex flex-wrap items-start gap-x-6 gap-y-3">
			<div class="flex min-w-0 flex-[1_1_420px] flex-col gap-1.5">
				<div class="flex flex-wrap items-center gap-2.5">
					<span
						class="inline-flex h-[22px] items-center rounded-md bg-[var(--color-bg-card)] px-2 text-xs font-medium text-[var(--color-text-secondary)]"
						title={data.kind}>{tagOf(data.kind)}</span
					>
					<h1 class="min-w-0 break-all text-xl font-semibold text-[var(--color-text-primary)]">
						{data.value}
					</h1>
					{#if headerVerdict}
						<span
							class="text-sm font-semibold capitalize {verdictColor[headerVerdict] ??
								'text-[var(--color-text-secondary)]'}">{headerVerdict}</span
						>
					{/if}
				</div>
				<p class="text-[13px] text-[var(--color-text-secondary)]">
					{seenSummary}
				</p>
			</div>
			<div class="flex gap-2">
				<span
					class="inline-flex h-8 items-center gap-1 rounded-lg border border-[var(--color-border)] pl-1 pr-3 text-[13px] font-medium text-[var(--color-text-primary)]"
				>
					<CopyButton value={data.value} size="sm" />Copy
				</span>
				<button
					type="button"
					onclick={(e) => openIndicatorMenu(e.currentTarget, data.kind, data.value)}
					class="inline-flex h-8 items-center gap-1.5 rounded-lg border border-[var(--color-border)] px-3 text-[13px] font-medium text-[var(--color-text-primary)] transition-colors hover:bg-[var(--color-bg-tertiary)]"
				>
					Look up and more
					<svg
						class="h-3.5 w-3.5"
						viewBox="0 0 24 24"
						fill="none"
						stroke="currentColor"
						stroke-width="2"
						stroke-linecap="round"
						stroke-linejoin="round"
						aria-hidden="true"><path d="m6 9 6 6 6-6" /></svg
					>
				</button>
			</div>
		</header>
	</div>

	{#if intelKind}
		<ReportSection
			id="intel"
			title="Intelligence"
			meta={entity && entity.enrichments.length > 0 ? String(entity.enrichments.length) : null}
		>
			{#snippet actions()}
				{#if canLookup}
					<button
						type="button"
						disabled={busy}
						onclick={lookUp}
						class="inline-flex h-8 items-center rounded-lg border border-[var(--color-border)] px-3 text-[13px] font-medium text-[var(--color-text-primary)] transition-colors hover:bg-[var(--color-bg-tertiary)] disabled:opacity-50"
						>{showLookup ? 'Look up' : 'Refresh'}</button
					>
				{/if}
			{/snippet}
			<div class="flex flex-col gap-4">
				{#if pending.length > 0}
					<p class="text-[13px] text-[var(--color-text-secondary)]">
						Looking up: {pending.join(', ')}…
					</p>
				{/if}
				{#if !entity || entity.enrichments.length === 0}
					{#if pending.length === 0}
						<p class="text-[13px] text-[var(--color-text-secondary)]">
							No indicator connector has answered about this indicator yet.
						</p>
					{/if}
				{:else}
					<div class="grid grid-cols-[repeat(auto-fill,minmax(360px,1fr))] gap-4">
						{#each entity.enrichments as e (e.connector)}
							{@const past = history[e.connector]}
							<article
								aria-label={e.connector}
								class="flex min-w-0 flex-col gap-2.5 rounded-lg border border-[var(--color-border)]/60 p-4"
							>
								<div class="flex flex-wrap items-center gap-2">
									<h3 class="text-sm font-semibold text-[var(--color-text-primary)]">
										{e.connector}
									</h3>
									<span class="text-xs text-[var(--color-text-secondary)]"
										>{e.connector_version}</span
									>
									<span class="ml-auto flex items-center gap-1.5">
										{#if e.answer === 'found'}
											<VerdictPill verdict={e.verdict} score={e.score} />
										{:else}
											<span
												class="inline-flex h-5 items-center rounded-full bg-[var(--color-bg-card)] px-2 text-xs font-medium text-[var(--color-text-secondary)]"
												>{ANSWER_LABELS[e.answer] ?? e.answer}</span
											>
										{/if}
									</span>
								</div>
								{#if e.summary}
									<p class="text-[13px] text-[var(--color-text-primary)]">{e.summary}</p>
								{/if}
								{#if e.labels.length > 0}
									<div class="flex flex-wrap gap-1">
										{#each e.labels as label (label)}
											<span
												class="inline-flex h-5 items-center rounded-md bg-[var(--color-bg-card)] px-1.5 text-xs font-medium text-[var(--color-text-secondary)]"
												>{label}</span
											>
										{/each}
									</div>
								{/if}
								{#if e.fields.length > 0}
									<table class="w-full border-collapse text-[13px] leading-5">
										<tbody>
											{#each e.fields as f, i (f.key + ':' + i)}
												<tr class="border-b border-[var(--color-border)]/35 last:border-b-0">
													<th
														scope="row"
														class="w-1/3 py-1.5 pr-3 text-left align-top font-medium text-[var(--color-text-secondary)]"
														>{f.key}</th
													>
													<td class="break-all py-1.5 text-[var(--color-text-primary)]"
														>{f.value}</td
													>
												</tr>
											{/each}
										</tbody>
									</table>
								{/if}
								{#if e.error}
									<p class="text-xs text-red-300">{e.error}</p>
								{/if}
								<div
									class="flex flex-wrap items-center gap-2 text-xs text-[var(--color-text-secondary)]"
								>
									<span title={e.fetched_on}>fetched {relativeTimeInline(e.fetched_on)}</span>
									{#if e.stale}
										<span
											class="inline-flex h-5 items-center rounded-md bg-amber-500/15 px-1.5 font-medium text-amber-200"
											title="The next task or refresh asks again">stale</span
										>
									{/if}
								</div>
								<details
									class="text-xs"
									ontoggle={(ev) => loadHistory(e.connector, ev.currentTarget.open)}
								>
									<summary
										class="cursor-pointer text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)]"
										>History</summary
									>
									{#if past === 'loading'}
										<p class="pt-2 text-[var(--color-text-secondary)]">Loading…</p>
									{:else if past === 'error'}
										<p class="pt-2 text-red-300">The history could not be loaded.</p>
									{:else if past && past.length === 0}
										<p class="pt-2 text-[var(--color-text-secondary)]">No earlier answers.</p>
									{:else if past}
										<ul class="flex flex-col gap-1.5 pt-2">
											{#each past as h, i (h.fetched_on + ':' + i)}
												<li class="flex flex-wrap items-center gap-2">
													<span class="w-20 shrink-0 text-[var(--color-text-secondary)]"
														>{shortDate(h.fetched_on)}</span
													>
													{#if h.answer === 'found'}
														<VerdictPill verdict={h.verdict} score={h.score} />
													{:else}
														<span class="text-[var(--color-text-secondary)]">Not found</span>
													{/if}
													{#if h.summary}
														<span class="min-w-0 truncate text-[var(--color-text-primary)]"
															>{h.summary}</span
														>
													{/if}
												</li>
											{/each}
										</ul>
									{/if}
								</details>
							</article>
						{/each}
					</div>
				{/if}
				{#if entity && entity.related.length > 0}
					<section aria-label="Related (intel)" class="flex flex-col gap-1.5">
						<h3 class="text-sm font-semibold text-[var(--color-text-primary)]">Related (intel)</h3>
						<div
							class="flex flex-col divide-y divide-[var(--color-border)]/60 border-y border-[var(--color-border)]/60"
						>
							{#each entity.related as r, i (r.connector + ':' + r.kind + ':' + r.value + ':' + i)}
								<div class="flex h-10 items-center gap-2.5 px-2 text-[13px]">
									<span
										class="inline-flex h-5 w-16 shrink-0 items-center justify-center truncate rounded-md bg-[var(--color-bg-card)] px-1 text-xs font-medium text-[var(--color-text-secondary)]"
										title={r.kind}>{tagOf(r.kind)}</span
									>
									{#if r.indicator_id !== null}
										<a
											href={indicatorHref(r.kind, r.value)}
											class="min-w-0 flex-1 truncate text-[var(--color-text-primary)] hover:text-[var(--color-accent-hover)]"
											title={r.value}>{r.value}</a
										>
									{:else}
										<span
											class="min-w-0 flex-1 truncate text-[var(--color-text-primary)]"
											title={r.value}>{r.value}</span
										>
									{/if}
									{#if r.context}
										<span class="min-w-0 truncate text-xs text-[var(--color-text-secondary)]"
											>{r.context}</span
										>
									{/if}
									<span class="shrink-0 text-xs text-[var(--color-text-secondary)]"
										>{r.connector}</span
									>
								</div>
							{/each}
						</div>
					</section>
				{/if}
			</div>
		</ReportSection>
	{/if}

	<div
		class="flex flex-wrap divide-x divide-[var(--color-border)]/60 border-y border-[var(--color-border)]/60"
	>
		{#each stats as s (s.label)}
			<div class="flex min-w-[140px] flex-1 flex-col gap-1 px-4 py-3.5">
				<span class="text-xs font-medium text-[var(--color-text-secondary)]">{s.label}</span>
				<span class="text-lg font-semibold tabular-nums text-[var(--color-text-primary)]"
					>{s.value}</span
				>
			</div>
		{/each}
	</div>

	<figure class="flex flex-col gap-2">
		<figcaption class="flex items-baseline justify-between gap-3">
			<span class="text-sm font-semibold text-[var(--color-text-primary)]"
				>Samples seen per day</span
			>
			<span class="text-xs text-[var(--color-text-secondary)]"
				>Last 30 days{windowDays ? ` · counts cover the last ${windowDays} days` : ''}</span
			>
		</figcaption>
		<ActivityBars {buckets} />
	</figure>

	<section aria-label="Related" class="flex flex-col gap-2">
		<div class="flex flex-wrap items-center gap-3 border-b border-[var(--color-border)]/60 pb-2">
			<nav aria-label="Related" class="flex gap-1">
				{#each tabs as t (t.id)}
					<button
						type="button"
						aria-current={tab === t.id ? 'page' : undefined}
						onclick={() => (tab = t.id)}
						class="inline-flex h-8 items-center gap-1.5 rounded-lg px-3 text-[13px] font-medium transition-colors {tab ===
						t.id
							? 'bg-[var(--color-bg-card)] text-[var(--color-text-primary)]'
							: 'text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)]'}"
					>
						{t.label}{#if t.count !== null}<span
								class="text-xs tabular-nums text-[var(--color-text-secondary)]">{t.count}</span
							>{/if}
					</button>
				{/each}
			</nav>
			<a
				href={searchHref({ q: data.qSamples })}
				class="ml-auto inline-flex items-center gap-1 text-[13px] font-medium text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)]"
			>
				Open in search
				<svg
					class="h-3.5 w-3.5"
					viewBox="0 0 24 24"
					fill="none"
					stroke="currentColor"
					stroke-width="2"
					stroke-linecap="round"
					stroke-linejoin="round"
					aria-hidden="true"><path d="m9 18 6-6-6-6" /></svg
				>
			</a>
		</div>

		{#if tab === 'relations'}
			{#if data.relations.length === 0}
				<p class="px-2 py-8 text-center text-[13px] text-[var(--color-text-secondary)]">
					No other indicators were reported alongside this one.
				</p>
			{:else}
				<p class="px-2 text-xs text-[var(--color-text-secondary)]">{relationNote}</p>
				<div class="grid grid-cols-[repeat(auto-fit,minmax(400px,1fr))] gap-x-10 gap-y-7 pt-2">
					{#each data.relations as g (g.title)}
						<section aria-label={g.title} class="flex min-w-0 flex-col gap-1.5">
							<div class="flex items-baseline gap-2 px-2">
								<h3 class="text-sm font-semibold text-[var(--color-text-primary)]">{g.title}</h3>
								<span class="text-xs text-[var(--color-text-secondary)]">{g.items.length}</span>
							</div>
							<div
								class="flex flex-col divide-y divide-[var(--color-border)]/60 border-y border-[var(--color-border)]/60"
							>
								{#each g.items as item (item.kind + item.value)}
									<div
										class="flex h-10 items-center gap-2.5 pl-2 pr-1 text-[13px] transition-colors hover:bg-[var(--color-bg-secondary)]"
									>
										<span
											class="inline-block h-5 w-[92px] shrink-0 truncate rounded-md bg-[var(--color-bg-card)] px-1.5 text-center text-xs font-medium leading-5 text-[var(--color-text-secondary)]"
											title={item.kind}>{tagOf(item.kind)}</span
										>
										<a
											href={indicatorHref(item.kind, item.value)}
											class="min-w-0 flex-1 truncate text-[var(--color-text-primary)] hover:text-[var(--color-accent-hover)]"
											title={item.value}>{item.value}</a
										>
										<span
											class="w-[84px] shrink-0 text-right text-xs tabular-nums text-[var(--color-text-secondary)]"
											>{item.count} {unitLabel(item.count)}</span
										>
										<button
											type="button"
											aria-label="More actions for {item.value}"
											onclick={(e) => openIndicatorMenu(e.currentTarget, item.kind, item.value)}
											class="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-[var(--color-text-secondary)] transition-colors hover:bg-[var(--color-bg-tertiary)] hover:text-[var(--color-text-primary)]"
										>
											<svg
												class="h-3.5 w-3.5"
												viewBox="0 0 24 24"
												fill="currentColor"
												aria-hidden="true"
												><circle cx="5" cy="12" r="1.8" /><circle cx="12" cy="12" r="1.8" /><circle
													cx="19"
													cy="12"
													r="1.8"
												/></svg
											>
										</button>
									</div>
								{/each}
							</div>
						</section>
					{/each}
				</div>
			{/if}
		{:else if tab === 'graph'}
			<IndicatorGraph {graph} />
		{:else if tab === 'samples'}
			{#if data.samples.items.length === 0}
				<p class="px-2 py-8 text-center text-[13px] text-[var(--color-text-secondary)]">
					No samples yet.
				</p>
			{:else}
				<div class="flex flex-col divide-y divide-[var(--color-border)]/60">
					{#each data.samples.items as s (s.id)}
						<a
							href="/samples/{s.sha256}"
							class="grid min-h-14 grid-cols-[minmax(0,2fr)_150px_minmax(0,1fr)_88px] items-center gap-3 px-3 text-[13px] transition-colors hover:bg-[var(--color-bg-secondary)]"
						>
							<span class="flex min-w-0 flex-col gap-0.5">
								<span class="truncate text-sm font-medium text-[var(--color-text-primary)]"
									>{nameOf(s.sha256)}</span
								>
								<span class="truncate text-xs text-[var(--color-text-secondary)]"
									>{shortHash(s.sha256)} · {formatBytes(s.size)}</span
								>
							</span>
							<span><VerdictPill verdict={s.verdict} score={s.score} /></span>
							<span class="truncate text-[var(--color-text-secondary)]">{s.type ?? s.magic}</span>
							<span class="text-right text-[var(--color-text-secondary)]"
								>{relativeTime(s.created)}</span
							>
						</a>
					{/each}
				</div>
				{#if data.samples.has_more}
					<a
						href={searchHref({ q: data.qSamples })}
						class="self-center pt-2 text-[13px] text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)]"
						>See all {sampleTotal} samples in search</a
					>
				{/if}
			{/if}
		{:else if data.results.items.length === 0}
			<p class="px-2 py-8 text-center text-[13px] text-[var(--color-text-secondary)]">
				No findings yet.
			</p>
		{:else}
			<div class="flex flex-col divide-y divide-[var(--color-border)]/60">
				{#each data.results.items.slice(0, 50) as r (r.id)}
					<a
						href="/samples/{r.sha256}?run={r.task_id}"
						class="grid min-h-14 grid-cols-[minmax(0,1fr)_130px_88px] items-center gap-3 px-3 text-[13px] transition-colors hover:bg-[var(--color-bg-secondary)]"
					>
						<span class="flex min-w-0 flex-col gap-0.5">
							<span class="truncate text-sm font-medium text-[var(--color-text-primary)]"
								>{r.summary ?? `${r.plugin} result`}</span
							>
							<span class="truncate text-xs text-[var(--color-text-secondary)]"
								>{r.plugin} · {nameOf(r.sha256)}</span
							>
						</span>
						<span><VerdictPill verdict={r.verdict} /></span>
						<span class="text-right text-[var(--color-text-secondary)]"
							>{relativeTime(r.created)}</span
						>
					</a>
				{/each}
			</div>
		{/if}
	</section>
</div>
