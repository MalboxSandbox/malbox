<script lang="ts">
	import { goto } from '$app/navigation';
	import { tick } from 'svelte';
	import { search } from '#lib/api/search.ts';
	import { isApiError } from '#lib/api/errors.ts';
	import { formatBytes, taskStatusLabel, truncateMiddle } from '#lib/api/format.ts';
	import { toasts } from '#lib/stores/toasts.svelte.ts';
	import { groupFilters, searchHref, type Filter } from '#lib/search/query.ts';
	import { sampleNames, shortHash, displayName } from '#lib/search/names.ts';
	import { recentSearches } from '#lib/search/history.svelte.ts';
	import { relativeTime } from '#lib/search/time.ts';
	import {
		FACETS,
		INDICES,
		TAB_LABELS,
		fieldLabel,
		totalLabel,
		valueLabel
	} from '#lib/search/tabs.ts';
	import FacetRail from '#lib/components/search/FacetRail.svelte';
	import SamplePreview from '#lib/components/search/SamplePreview.svelte';
	import VerdictPill from '#lib/components/search/VerdictPill.svelte';
	import SearchHero from '#lib/components/search/SearchHero.svelte';
	import type { ResultHit, SampleHit, SearchIndex, TaskHit } from '#lib/api/types.ts';
	import type { PageData } from './$types';

	interface Props {
		data: PageData;
	}

	let { data }: Props = $props();

	// "Search by" inserts a field prefix into the field.
	const SEARCH_BY: [string, string][] = [
		['Hash', 'sha256:'],
		['Domain', 'network.domain:'],
		['IP address', 'network.ipv4:'],
		['URL', 'network.url:'],
		['File name', 'file.name:'],
		['Mutex', 'host.mutex:'],
		['Registry key', 'host.registry_key:'],
		['YARA rule', 'detection.yara_rule:'],
		['ATT&CK technique', 'ttp:'],
		['Label', 'label:'],
		['Plugin', 'plugin:']
	];

	const SYNTAX: [string, string][] = [
		['cdn-update', 'Hashes and every indicator'],
		['field:value', 'One field, e.g. verdict:malicious'],
		['"exact phrase"', 'Words in this order'],
		['a AND b, a OR b, NOT a', 'Combine terms; ( ) to group'],
		['CobaltStrike_*', 'Wildcard'],
		['score:>=80', 'Number ranges'],
		['created:>now-7d', 'Dates: YYYY-MM-DD or now-Nd']
	];

	let heroQuery = $state('');
	let hero: SearchHero | undefined = $state();

	async function fill(q: string) {
		heroQuery = q;
		await tick();
		hero?.focus();
	}

	const EXAMPLES: [string, string][] = [
		['Samples that contacted a domain', 'network.domain:"example.com"'],
		['Packed samples flagged malicious', 'verdict:malicious AND label:packed'],
		['Any process-injection technique', 'ttp:T1055*'],
		['Hits for a YARA rule family', 'detection.yara_rule:CobaltStrike_*'],
		['High-scoring samples this week', 'score:>=80 AND created:>now-7d']
	];

	let extraItems = $state<unknown[]>([]);
	let nextCursor = $state<string | null>(null);
	let hasMore = $state(false);
	let loadingMore = $state(false);
	let extraNames = $state<Map<string, string>>(new Map());
	let selected = $state(0);
	let editing = $state(false);
	let draft = $state('');

	$effect(() => {
		extraItems = [];
		extraNames = new Map();
		nextCursor = data.page?.next_cursor ?? null;
		hasMore = data.page?.has_more ?? false;
		selected = 0;
		editing = false;
	});

	const items = $derived(data.page ? [...data.page.items, ...extraItems] : []);
	const nameOf = (sha: string | null | undefined) =>
		sha ? (data.names.get(sha) ?? extraNames.get(sha)) : undefined;
	const groups = $derived(groupFilters(data.filters));

	interface Row {
		key: string;
		title: string;
		meta: string;
		when: string;
		verdict: string | null;
		score: number | null;
		sha256: string | null;
		sample: SampleHit | null;
	}

	const rows = $derived.by((): Row[] => {
		if (data.index === 'samples') {
			return (items as SampleHit[]).map((h) => ({
				key: `s${h.id}`,
				title: truncateMiddle(nameOf(h.sha256) ?? shortHash(h.sha256)),
				meta: [shortHash(h.sha256), h.type ?? h.magic, formatBytes(h.size)].join(' · '),
				when: relativeTime(h.created),
				verdict: h.verdict,
				score: h.score,
				sha256: h.sha256,
				sample: h
			}));
		}
		if (data.index === 'tasks') {
			return (items as TaskHit[]).map((h) => ({
				key: `t${h.id}`,
				title: truncateMiddle(displayName(h.target)),
				meta: [`Run #${h.id}`, taskStatusLabel(h.status), h.platform ?? '', h.owner ?? '']
					.filter(Boolean)
					.join(' · '),
				when: relativeTime(h.created),
				verdict: h.verdict,
				score: h.score,
				sha256: h.sha256,
				sample: null
			}));
		}
		return (items as ResultHit[]).map((h) => ({
			key: `r${h.id}`,
			title: h.summary ?? `${h.plugin} result`,
			meta: [h.plugin, truncateMiddle(nameOf(h.sha256) ?? shortHash(h.sha256))].join(' · '),
			when: relativeTime(h.created),
			verdict: h.verdict,
			score: h.score,
			sha256: h.sha256,
			sample: null
		}));
	});

	const current = $derived(rows[Math.min(selected, rows.length - 1)] ?? null);

	function go(filters: Filter[], index: SearchIndex = data.index, q = data.text) {
		void goto(searchHref({ q, index, filters }));
	}

	function toggle(field: string, value: string) {
		const on = data.filters.some((f) => f.field === field && f.value === value);
		go(
			on
				? data.filters.filter((f) => !(f.field === field && f.value === value))
				: [...data.filters, { field, value }]
		);
	}

	function clearField(field: string) {
		go(data.filters.filter((f) => f.field !== field));
	}

	function startEditing() {
		draft = data.queries[data.index] || data.text;
		editing = true;
	}

	function applyDraft(e: SubmitEvent) {
		e.preventDefault();
		recentSearches.add(draft);
		go([], data.index, draft);
	}

	async function loadMore() {
		if (loadingMore || !nextCursor) return;
		loadingMore = true;
		try {
			const page = await search<unknown>(globalThis.fetch, data.index, {
				q: data.queries[data.index],
				cursor: nextCursor,
				limit: 25
			});
			extraItems = [...extraItems, ...page.items];
			nextCursor = page.next_cursor;
			hasMore = page.has_more;
			if (data.index !== 'tasks') {
				const shas = (page.items as { sha256: string }[]).map((h) => h.sha256);
				const more = await sampleNames(globalThis.fetch, shas);
				extraNames = new Map([...extraNames, ...more]);
			}
		} catch (e) {
			const message = isApiError(e) ? e.message : e instanceof Error ? e.message : String(e);
			toasts.push({ kind: 'error', message: `Failed to load more results: ${message}` });
		} finally {
			loadingMore = false;
		}
	}

	const summary = $derived(
		INDICES.flatMap((i) => {
			const t = data.totals[i];
			return t ? [`${totalLabel(t)} ${TAB_LABELS[i].toLowerCase()}`] : [];
		}).join(' · ')
	);
</script>

<div class="mx-auto flex max-w-7xl flex-col gap-4">
	{#if data.capabilities.state === 'reindexing'}
		<p class="rounded-lg bg-amber-500/10 px-4 py-3 text-sm text-amber-200">
			Search index is being rebuilt; results may be incomplete.
		</p>
	{:else if data.capabilities.state === 'degraded'}
		<p class="rounded-lg bg-red-500/10 px-4 py-3 text-sm text-red-300">
			Search backend error: {data.capabilities.last_error}
		</p>
	{/if}

	{#if data.landing}
		<div class="flex flex-col gap-12 pt-10">
			<section
				aria-labelledby="search-title"
				class="mx-auto flex w-full max-w-[720px] flex-col gap-4"
			>
				<div class="flex flex-col gap-1.5 text-center">
					<h1 id="search-title" class="text-2xl font-semibold text-[var(--color-text-primary)]">
						Search
					</h1>
					<p class="text-sm text-[var(--color-text-secondary)]">
						Find samples, runs and findings by hash, indicator, file name or any field.
					</p>
				</div>
				<SearchHero bind:this={hero} bind:value={heroQuery} />
				<div class="flex flex-wrap items-center gap-1.5">
					<span class="mr-1 text-xs font-medium text-[var(--color-text-secondary)]">Search by</span>
					{#each SEARCH_BY as [label, prefix] (prefix)}
						<button
							type="button"
							title={prefix}
							onclick={() => fill(prefix)}
							class="inline-flex h-[26px] items-center rounded-md bg-[var(--color-bg-tertiary)] px-2 text-xs font-medium text-[var(--color-text-secondary)] transition-colors hover:bg-[var(--color-bg-card)] hover:text-[var(--color-text-primary)]"
							>{label}</button
						>
					{/each}
				</div>
			</section>

			<div class="grid grid-cols-[repeat(auto-fit,minmax(320px,1fr))] gap-x-10 gap-y-8">
				<section aria-label="Recent searches" class="flex min-w-0 flex-col gap-2">
					<h2 class="text-sm font-semibold text-[var(--color-text-primary)]">Recent</h2>
					{#if recentSearches.entries.length === 0}
						<p
							class="border-y border-[var(--color-border)]/60 px-3 py-3 text-[13px] text-[var(--color-text-secondary)]"
						>
							Searches you run show up here.
						</p>
					{:else}
						<div
							class="flex flex-col divide-y divide-[var(--color-border)]/60 border-y border-[var(--color-border)]/60"
						>
							{#each recentSearches.entries as r (r.q)}
								<a
									href={searchHref({ q: r.q })}
									class="flex h-11 items-center gap-3 px-3 text-[13px] text-[var(--color-text-primary)] transition-colors hover:bg-[var(--color-bg-secondary)]"
								>
									<svg
										class="h-[15px] w-[15px] shrink-0 text-[var(--color-text-secondary)]"
										viewBox="0 0 24 24"
										fill="none"
										stroke="currentColor"
										stroke-width="2"
										stroke-linecap="round"
										stroke-linejoin="round"
										aria-hidden="true"><circle cx="12" cy="12" r="9" /><path d="M12 7v5l3 2" /></svg
									>
									<span class="min-w-0 flex-1 truncate">{r.q}</span>
									{#if r.at}
										<span class="shrink-0 text-xs text-[var(--color-text-secondary)]"
											>{relativeTime(r.at)}</span
										>
									{/if}
								</a>
							{/each}
						</div>
					{/if}
				</section>

				<section aria-label="Example searches" class="flex min-w-0 flex-col gap-2">
					<h2 class="text-sm font-semibold text-[var(--color-text-primary)]">Try a search</h2>
					<div
						class="flex flex-col divide-y divide-[var(--color-border)]/60 border-y border-[var(--color-border)]/60"
					>
						{#each EXAMPLES as [title, q] (q)}
							<button
								type="button"
								onclick={() => fill(q)}
								class="flex w-full flex-col items-start gap-0.5 px-3 py-2 text-left transition-colors hover:bg-[var(--color-bg-secondary)]"
							>
								<span class="text-[13px] font-medium text-[var(--color-text-primary)]">{title}</span
								>
								<span class="max-w-full truncate text-xs text-[var(--color-text-secondary)]"
									>{q}</span
								>
							</button>
						{/each}
					</div>
				</section>

				<section aria-label="Query syntax" class="flex min-w-0 flex-col gap-2">
					<h2 class="text-sm font-semibold text-[var(--color-text-primary)]">Query syntax</h2>
					<dl
						class="flex flex-col divide-y divide-[var(--color-border)]/60 border-y border-[var(--color-border)]/60"
					>
						{#each SYNTAX as [syntax, meaning] (syntax)}
							<div class="grid min-h-10 grid-cols-2 items-center gap-3 px-3 text-[13px]">
								<dt class="truncate text-[var(--color-text-primary)]">{syntax}</dt>
								<dd class="text-[var(--color-text-secondary)]">{meaning}</dd>
							</div>
						{/each}
					</dl>
					{#if !data.capabilities.operators.fuzzy}
						<p class="pt-1 text-xs text-[var(--color-text-secondary)]">
							Fuzzy (~) and proximity search need the OpenSearch backend.
						</p>
					{/if}
				</section>
			</div>
		</div>
	{:else}
		<div class="flex flex-col gap-3">
			<div class="flex flex-wrap items-center gap-x-3 gap-y-2">
				<h1 class="min-w-0 break-all text-xl font-semibold text-[var(--color-text-primary)]">
					{#if data.text.trim()}
						Results for <span class="text-[var(--color-text-secondary)]">“</span
						>{data.text.trim()}<span class="text-[var(--color-text-secondary)]">”</span>
					{:else}
						Filtered results
					{/if}
				</h1>
				<span class="text-[13px] text-[var(--color-text-secondary)]">{summary}</span>
				<button
					type="button"
					onclick={() => (editing ? (editing = false) : startEditing())}
					aria-pressed={editing}
					class="ml-auto inline-flex h-8 items-center gap-1.5 rounded-lg px-2.5 text-[13px] font-medium transition-colors hover:bg-[var(--color-bg-tertiary)] hover:text-[var(--color-text-primary)] {editing
						? 'bg-[var(--color-bg-card)] text-[var(--color-text-primary)]'
						: 'text-[var(--color-text-secondary)]'}"
				>
					<svg
						class="h-3.5 w-3.5"
						viewBox="0 0 24 24"
						fill="none"
						stroke="currentColor"
						stroke-width="2"
						stroke-linecap="round"
						stroke-linejoin="round"
						aria-hidden="true"><path d="m16 18 6-6-6-6M8 6l-6 6 6 6" /></svg
					>
					Edit as query
				</button>
			</div>

			{#if editing}
				<form onsubmit={applyDraft} class="flex gap-2">
					<label for="raw-query" class="sr-only">Query</label>
					<input
						id="raw-query"
						bind:value={draft}
						spellcheck="false"
						class="h-9 min-w-0 flex-1 rounded-lg border border-[var(--color-border)] bg-[var(--color-bg-secondary)] px-3 text-[13px] text-[var(--color-text-primary)] focus:border-[var(--color-accent)] focus:outline-none"
					/>
					<button
						type="submit"
						class="h-9 rounded-lg bg-[var(--color-accent)] px-3 text-[13px] font-medium text-white transition-colors hover:bg-[var(--color-accent-hover)]"
						>Apply</button
					>
				</form>
			{/if}

			{#if groups.length > 0}
				<div class="flex flex-wrap items-center gap-1.5">
					{#each groups as g (g.field)}
						<span
							class="inline-flex h-7 items-center gap-1 whitespace-nowrap rounded-md bg-[var(--color-bg-card)] pl-2 pr-0.5 text-[13px]"
						>
							<span class="text-[var(--color-text-secondary)]">{fieldLabel(g.field)}</span>
							<span class="text-[var(--color-text-secondary)]"
								>{g.values.length > 1 ? 'is any of' : 'is'}</span
							>
							<span class="font-medium text-[var(--color-text-primary)]"
								>{g.values.map((v) => valueLabel(g.field, v)).join(', ')}</span
							>
							<button
								type="button"
								aria-label="Remove {fieldLabel(g.field)} filter"
								onclick={() => clearField(g.field)}
								class="inline-flex h-[22px] w-[22px] items-center justify-center rounded text-[var(--color-text-secondary)] transition-colors hover:bg-[var(--color-border)] hover:text-[var(--color-text-primary)]"
							>
								<svg
									class="h-3 w-3"
									viewBox="0 0 24 24"
									fill="none"
									stroke="currentColor"
									stroke-width="2.5"
									stroke-linecap="round"
									aria-hidden="true"><path d="M18 6 6 18M6 6l12 12" /></svg
								>
							</button>
						</span>
					{/each}
					<button
						type="button"
						onclick={() => go([])}
						class="h-7 px-2 text-[13px] text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)]"
						>Clear all</button
					>
				</div>
			{/if}
		</div>

		<div class="flex flex-wrap items-start gap-6">
			<div class="min-w-0 flex-[1_1_200px] lg:max-w-[232px]">
				<FacetRail
					fields={FACETS[data.index]}
					facets={data.facets?.facets ?? {}}
					filters={data.filters}
					windowDays={data.facets?.window_days ?? data.capabilities.facet_window_days}
					onToggle={toggle}
					onClear={clearField}
				/>
			</div>

			<section aria-label="Results" class="flex min-w-0 flex-[999_1_420px] flex-col gap-2">
				<nav
					aria-label="Result type"
					class="flex flex-wrap gap-1 border-b border-[var(--color-border)]/60 pb-2"
				>
					{#each INDICES as i (i)}
						<a
							href={searchHref({ q: data.text, index: i, filters: data.filters })}
							aria-current={data.index === i ? 'page' : undefined}
							class="inline-flex h-8 items-center gap-1.5 rounded-lg px-3 text-[13px] font-medium transition-colors {data.index ===
							i
								? 'bg-[var(--color-bg-card)] text-[var(--color-text-primary)]'
								: 'text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)]'}"
						>
							{TAB_LABELS[i]}
							<span class="text-xs tabular-nums text-[var(--color-text-secondary)]"
								>{totalLabel(data.totals[i])}</span
							>
						</a>
					{/each}
				</nav>

				{#if data.error}
					<p class="rounded-lg bg-red-500/10 px-3 py-2 text-[13px] text-red-300">{data.error}</p>
				{:else if !data.queries[data.index]}
					<p class="px-3 py-8 text-center text-[13px] text-[var(--color-text-secondary)]">
						These filters don't apply to {TAB_LABELS[data.index].toLowerCase()}. Remove them or pick
						another tab.
					</p>
				{:else if rows.length === 0}
					<p class="px-3 py-8 text-center text-[13px] text-[var(--color-text-secondary)]">
						No {TAB_LABELS[data.index].toLowerCase()} match.
					</p>
				{:else}
					<div
						role="listbox"
						aria-label={TAB_LABELS[data.index]}
						class="flex flex-col divide-y divide-[var(--color-border)]/60"
					>
						{#each rows as row, i (row.key)}
							<button
								type="button"
								role="option"
								aria-selected={current?.key === row.key}
								onclick={() => (selected = i)}
								ondblclick={() => row.sha256 && goto(`/samples/${row.sha256}`)}
								class="flex w-full flex-col gap-1.5 rounded-lg p-3 text-left transition-colors {current?.key ===
								row.key
									? 'bg-[var(--color-bg-tertiary)]'
									: 'hover:bg-[var(--color-bg-secondary)]'}"
							>
								<span class="flex items-center gap-2">
									<span
										class="min-w-0 flex-1 truncate text-sm font-medium text-[var(--color-text-primary)]"
										>{row.title}</span
									>
									<span class="shrink-0 text-xs text-[var(--color-text-secondary)]">{row.when}</span
									>
								</span>
								<span class="flex min-w-0 items-center gap-2">
									<VerdictPill verdict={row.verdict} score={row.score} />
									<span class="min-w-0 truncate text-xs text-[var(--color-text-secondary)]"
										>{row.meta}</span
									>
								</span>
							</button>
						{/each}
					</div>
					{#if hasMore}
						<div class="flex justify-center pt-2">
							<button
								type="button"
								onclick={loadMore}
								disabled={loadingMore}
								class="inline-flex h-8 items-center rounded-lg border border-[var(--color-border)] px-3 text-[13px] font-medium text-[var(--color-text-primary)] transition-colors hover:bg-[var(--color-bg-tertiary)] disabled:cursor-not-allowed disabled:opacity-50"
							>
								{loadingMore ? 'Loading…' : 'Load more'}
							</button>
						</div>
					{/if}
				{/if}
			</section>

			{#if current?.sha256}
				<div class="min-w-0 flex-[1_1_340px] lg:max-w-[400px]">
					{#key current.sha256}
						<SamplePreview
							sha256={current.sha256}
							hit={current.sample}
							name={nameOf(current.sha256)}
							term={data.text}
						/>
					{/key}
				</div>
			{/if}
		</div>
	{/if}
</div>
