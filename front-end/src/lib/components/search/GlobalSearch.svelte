<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { search } from '#lib/api/search.ts';
	import { kindLabel } from '#lib/indicators/kinds.ts';
	import { detectHash, detectIndicator, indicatorHref, searchHref } from '#lib/search/query.ts';
	import { recentSearches } from '#lib/search/history.svelte.ts';
	import { sampleNames, shortHash } from '#lib/search/names.ts';
	import { truncateMiddle } from '#lib/api/format.ts';
	import VerdictPill from './VerdictPill.svelte';
	import type { ResultHit, SampleHit } from '#lib/api/types.ts';

	type Row =
		| { kind: 'recent'; group: string; id: string; href: string; q: string }
		| { kind: 'all'; group: string; id: string; href: string; q: string }
		| { kind: 'exact'; group: string; id: string; href: string; hit: SampleHit; name: string }
		| { kind: 'page'; group: string; id: string; href: string; tag: string; value: string }
		| { kind: 'indicator'; group: string; id: string; href: string; tag: string; value: string }
		| { kind: 'sample'; group: string; id: string; href: string; hit: SampleHit; name: string };

	// "Search by" inserts a field prefix; values come from the query language.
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

	let text = $state('');
	let open = $state(false);
	let active = $state(0);
	let loading = $state(false);
	let samples = $state<SampleHit[]>([]);
	let names = $state<Map<string, string>>(new Map());
	let indicators = $state<{ kind: string; value: string }[]>([]);
	let input: HTMLInputElement | undefined = $state();
	let root: HTMLDivElement | undefined = $state();
	let seq = 0;

	const trimmed = $derived(text.trim());

	// The bar shows what the current page is about: the query on the results
	// page, the indicator on its page, nothing elsewhere.
	$effect(() => {
		const url = page.url;
		if (url.pathname === '/search') {
			text = url.searchParams.get('q') ?? '';
		} else if (url.pathname.startsWith('/indicators/')) {
			const parts = url.pathname.split('/');
			text = decodeURIComponent(parts.slice(3).join('/'));
		} else {
			text = '';
		}
	});

	$effect(() => {
		const t = trimmed;
		if (!open || !t) {
			samples = [];
			indicators = [];
			loading = false;
			return;
		}
		const id = ++seq;
		loading = true;
		const timer = setTimeout(() => void suggest(t, id), 180);
		return () => clearTimeout(timer);
	});

	async function suggest(t: string, id: number) {
		const hash = detectHash(t);
		const [s, r] = await Promise.allSettled([
			search<SampleHit>(globalThis.fetch, 'samples', { q: t, limit: 5 }),
			hash
				? Promise.resolve(null)
				: search<ResultHit>(globalThis.fetch, 'results', { q: t, limit: 20 })
		]);
		if (id !== seq) return;
		// A query is often invalid while it is being typed (`verdict:`), so a
		// failed suggestion just shows none; the results page reports the error
		// once the search is submitted with Enter.
		if (s.status === 'rejected') {
			samples = [];
			indicators = [];
			loading = false;
			return;
		}
		samples = s.value.items;
		const lower = t.toLowerCase();
		const found: { kind: string; value: string }[] = [];
		if (r.status === 'fulfilled' && r.value) {
			for (const hit of r.value.items) {
				for (const ind of hit.indicators) {
					if (found.length >= 5) break;
					if (!ind.value.toLowerCase().includes(lower)) continue;
					if (found.some((f) => f.kind === ind.kind && f.value === ind.value)) continue;
					found.push(ind);
				}
			}
		}
		indicators = found;
		loading = false;
		const n = await sampleNames(
			globalThis.fetch,
			samples.map((h) => h.sha256)
		);
		if (id === seq) names = n;
	}

	const rows = $derived.by((): Row[] => {
		const t = trimmed;
		if (!t) {
			return recentSearches.items.map((q) => ({
				kind: 'recent' as const,
				group: 'Recent searches',
				id: `recent:${q}`,
				href: searchHref({ q }),
				q
			}));
		}
		const list: Row[] = [{ kind: 'all', group: '', id: 'all', href: searchHref({ q: t }), q: t }];
		const lower = t.toLowerCase();
		const exact = detectHash(t)
			? samples.find((h) => [h.sha256, h.sha1, h.md5, h.sha512].includes(lower))
			: undefined;
		if (exact) {
			list.push({
				kind: 'exact',
				group: 'Exact match',
				id: `exact:${exact.sha256}`,
				href: `/samples/${exact.sha256}`,
				hit: exact,
				name: names.get(exact.sha256) ?? shortHash(exact.sha256)
			});
		}
		const named = detectIndicator(t);
		if (named && !named.kind.startsWith('hash.')) {
			list.push({
				kind: 'page',
				group: 'Indicator',
				id: `page:${named.kind}|${named.value}`,
				href: indicatorHref(named.kind, named.value),
				tag: kindLabel(named.kind),
				value: named.value
			});
		}
		for (const ind of indicators) {
			if (
				named &&
				ind.kind === named.kind &&
				ind.value.toLowerCase() === named.value.toLowerCase()
			) {
				continue;
			}
			list.push({
				kind: 'indicator',
				group: 'Indicators',
				id: `ind:${ind.kind}|${ind.value}`,
				href: indicatorHref(ind.kind, ind.value),
				tag: kindLabel(ind.kind),
				value: ind.value
			});
		}
		for (const hit of samples) {
			if (exact && hit.sha256 === exact.sha256) continue;
			list.push({
				kind: 'sample',
				group: 'Samples',
				id: `sample:${hit.sha256}`,
				href: `/samples/${hit.sha256}`,
				hit,
				name: names.get(hit.sha256) ?? shortHash(hit.sha256)
			});
		}
		return list;
	});

	// A pasted hash that matches opens its report on Enter; otherwise Enter searches.
	$effect(() => {
		const i = rows.findIndex((r) => r.kind === 'exact');
		active = i >= 0 ? i : 0;
	});

	function go(row: Row) {
		if (row.kind === 'all' || row.kind === 'recent') recentSearches.add(row.q);
		open = false;
		input?.blur();
		void goto(row.href);
	}

	function submit() {
		const row = rows[active];
		if (row) go(row);
		else if (trimmed)
			go({ kind: 'all', group: '', id: 'all', href: searchHref({ q: trimmed }), q: trimmed });
	}

	function onKey(e: KeyboardEvent) {
		if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
			e.preventDefault();
			open = true;
			if (rows.length === 0) return;
			const step = e.key === 'ArrowDown' ? 1 : -1;
			active = (active + step + rows.length) % rows.length;
		} else if (e.key === 'Enter') {
			e.preventDefault();
			submit();
		} else if (e.key === 'Escape') {
			open = false;
			input?.blur();
		}
	}

	function onGlobalKey(e: KeyboardEvent) {
		const target = e.target as HTMLElement | null;
		const typing =
			!!target &&
			(target.tagName === 'INPUT' ||
				target.tagName === 'TEXTAREA' ||
				target.tagName === 'SELECT' ||
				target.isContentEditable);
		if (((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') || (e.key === '/' && !typing)) {
			e.preventDefault();
			input?.focus();
			input?.select();
		}
	}

	function onFocusOut(e: FocusEvent) {
		const next = e.relatedTarget as Node | null;
		if (!next || !root?.contains(next)) open = false;
	}

	function insertField(prefix: string) {
		text = prefix;
		input?.focus();
	}
</script>

<svelte:window onkeydown={onGlobalKey} />

<div class="relative w-full max-w-[420px]" bind:this={root} onfocusout={onFocusOut}>
	<div
		class="flex h-[39px] items-center gap-2.5 rounded-lg border bg-[var(--color-bg-secondary)] pl-3 pr-2 transition-colors {open
			? 'border-[var(--color-accent)]'
			: 'border-[var(--color-border)]'}"
	>
		<svg
			class="h-4 w-4 shrink-0 text-[var(--color-text-secondary)]"
			viewBox="0 0 24 24"
			fill="none"
			stroke="currentColor"
			stroke-width="2"
			stroke-linecap="round"
			stroke-linejoin="round"
			aria-hidden="true"><circle cx="11" cy="11" r="7" /><path d="m20 20-3.5-3.5" /></svg
		>
		<input
			bind:this={input}
			bind:value={text}
			onfocus={() => (open = true)}
			onkeydown={onKey}
			type="text"
			role="combobox"
			aria-label="Search"
			aria-autocomplete="list"
			aria-expanded={open}
			aria-controls="global-search-list"
			aria-activedescendant={open && rows[active] ? `gs-${active}` : undefined}
			autocomplete="off"
			spellcheck="false"
			placeholder="Search hashes, domains, IPs, file names…"
			class="min-w-0 flex-1 bg-transparent text-sm text-[var(--color-text-primary)] placeholder:text-[var(--color-text-secondary)] focus:outline-none"
		/>
		<kbd
			class="inline-flex h-[21px] items-center rounded bg-[var(--color-bg-card)] px-1.5 font-sans text-[11px] font-medium text-[var(--color-text-secondary)]"
			>Ctrl K</kbd
		>
	</div>

	{#if open}
		<div
			class="absolute right-0 top-[calc(100%+6px)] z-50 flex w-[600px] max-w-[calc(100vw-48px)] flex-col overflow-hidden rounded-xl border border-[var(--color-border)] bg-[var(--color-bg-secondary)] shadow-lg shadow-black/25"
		>
			<div
				id="global-search-list"
				role="listbox"
				aria-label="Suggestions"
				class="max-h-[460px] overflow-auto p-1.5"
			>
				{#each rows as row, i (row.id)}
					{#if row.group && row.group !== rows[i - 1]?.group}
						<div class="px-2.5 pb-1 pt-2 text-xs font-medium text-[var(--color-text-secondary)]">
							{row.group}
						</div>
					{/if}
					<a
						id="gs-{i}"
						href={row.href}
						role="option"
						aria-selected={i === active}
						tabindex="-1"
						onmousedown={(e) => e.preventDefault()}
						onmouseenter={() => (active = i)}
						onclick={(e) => {
							e.preventDefault();
							go(row);
						}}
						class="flex min-h-9 items-center gap-2.5 rounded-lg px-2.5 text-[13px] text-[var(--color-text-primary)] {i ===
						active
							? 'bg-[var(--color-bg-card)]'
							: ''} {row.kind === 'exact' ? 'py-2.5' : ''}"
					>
						{#if row.kind === 'recent' || row.kind === 'all'}
							<svg
								class="h-[15px] w-[15px] shrink-0 text-[var(--color-text-secondary)]"
								viewBox="0 0 24 24"
								fill="none"
								stroke="currentColor"
								stroke-width="2"
								stroke-linecap="round"
								stroke-linejoin="round"
								aria-hidden="true"
							>
								{#if row.kind === 'recent'}
									<circle cx="12" cy="12" r="9" /><path d="M12 7v5l3 2" />
								{:else}
									<circle cx="11" cy="11" r="7" /><path d="m20 20-3.5-3.5" />
								{/if}
							</svg>
							{#if row.kind === 'recent'}
								<span class="min-w-0 flex-1 truncate">{row.q}</span>
							{:else}
								<span class="min-w-0 flex-1 truncate"
									>Search for <span class="font-semibold">{row.q}</span></span
								>
								<span class="shrink-0 text-xs text-[var(--color-text-secondary)]"
									>Samples, runs and findings</span
								>
							{/if}
						{:else if row.kind === 'exact'}
							<VerdictPill verdict={row.hit.verdict} score={row.hit.score} />
							<span class="flex min-w-0 flex-1 flex-col gap-0.5">
								<span class="truncate text-sm font-medium" title={row.name}
									>{truncateMiddle(row.name)}</span
								>
								<span class="truncate text-xs text-[var(--color-text-secondary)]"
									>{row.hit.type ?? row.hit.magic} · {row.hit.task_count}
									{row.hit.task_count === 1 ? 'run' : 'runs'}</span
								>
							</span>
							<span class="shrink-0 text-xs text-[var(--color-text-secondary)]">Open report</span>
						{:else if row.kind === 'page' || row.kind === 'indicator'}
							<span
								class="inline-flex h-5 w-[84px] shrink-0 items-center justify-center truncate rounded-md bg-[var(--color-bg-card)] px-1.5 text-xs font-medium text-[var(--color-text-secondary)]"
								>{row.tag}</span
							>
							<span class="min-w-0 flex-1 truncate">{row.value}</span>
							{#if row.kind === 'page'}
								<span class="shrink-0 text-xs text-[var(--color-text-secondary)]"
									>Open its page</span
								>
							{/if}
						{:else}
							<VerdictPill verdict={row.hit.verdict} score={row.hit.score} />
							<span class="min-w-0 truncate" title={row.name}>{truncateMiddle(row.name)}</span>
							<span class="min-w-0 flex-1 truncate text-xs text-[var(--color-text-secondary)]"
								>{shortHash(row.hit.sha256)} · {row.hit.type ?? row.hit.magic}</span
							>
						{/if}
					</a>
				{/each}

				{#if !trimmed}
					<div class="px-2.5 pb-1.5 pt-2 text-xs font-medium text-[var(--color-text-secondary)]">
						Search by
					</div>
					<div class="flex flex-wrap gap-1.5 px-2.5 pb-1.5">
						{#each SEARCH_BY as [label, prefix] (prefix)}
							<button
								type="button"
								onclick={() => insertField(prefix)}
								title={prefix}
								class="inline-flex h-[26px] items-center rounded-md bg-[var(--color-bg-tertiary)] px-2 text-xs font-medium text-[var(--color-text-secondary)] transition-colors hover:bg-[var(--color-bg-card)] hover:text-[var(--color-text-primary)]"
								>{label}</button
							>
						{/each}
					</div>
				{:else if loading && rows.length === 1}
					<p class="px-2.5 py-2 text-xs text-[var(--color-text-secondary)]">Looking…</p>
				{/if}
			</div>
			<div
				class="flex flex-wrap items-center gap-x-4 gap-y-1.5 border-t border-[var(--color-border)]/60 px-4 py-2 text-xs text-[var(--color-text-secondary)]"
			>
				<span class="inline-flex items-center gap-1.5"
					><kbd
						class="inline-flex h-5 items-center rounded bg-[var(--color-bg-card)] px-1.5 font-sans text-[11px] font-medium"
						>↑↓</kbd
					>Move</span
				>
				<span class="inline-flex items-center gap-1.5"
					><kbd
						class="inline-flex h-5 items-center rounded bg-[var(--color-bg-card)] px-1.5 font-sans text-[11px] font-medium"
						>Enter</kbd
					>Open</span
				>
				<span class="inline-flex items-center gap-1.5"
					><kbd
						class="inline-flex h-5 items-center rounded bg-[var(--color-bg-card)] px-1.5 font-sans text-[11px] font-medium"
						>Esc</kbd
					>Close</span
				>
			</div>
		</div>
	{/if}
</div>
