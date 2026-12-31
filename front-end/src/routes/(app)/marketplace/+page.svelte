<script lang="ts">
	import { onMount, untrack } from 'svelte';
	import { goto, invalidate } from '$app/navigation';
	import { page } from '$app/state';
	import { MonitorIcon, PlusIcon, RefreshCwIcon, ServerIcon } from '@lucide/svelte';
	import FindBar from '#lib/components/report/FindBar.svelte';
	import InstallDialog from '#lib/components/marketplace/InstallDialog.svelte';
	import PluginDetails from '#lib/components/marketplace/PluginDetails.svelte';
	import PluginTile from '#lib/components/marketplace/PluginTile.svelte';
	import ProgressTrack from '#lib/components/marketplace/ProgressTrack.svelte';
	import {
		getMarketplacePlugin,
		installPlugin,
		refreshRegistries,
		removePlugin,
		updatePlugin
	} from '#lib/api/marketplace.ts';
	import { outcomeToast } from '#lib/api/operations.ts';
	import { isApiError } from '#lib/api/errors.ts';
	import { splitDateTime } from '#lib/api/format.ts';
	import { auth } from '#lib/stores/auth.svelte.ts';
	import { toasts } from '#lib/stores/toasts.svelte.ts';
	import {
		groupEntries,
		inChip,
		installPlan,
		matches,
		mergeEntries,
		pendingEntry,
		type Entry,
		type EntryChip
	} from '#lib/marketplace/browse.ts';
	import { failureLine, percentOf, statusLine } from '#lib/marketplace/operation.ts';
	import { PluginOperations } from '#lib/marketplace/operations.svelte.ts';
	import type {
		MarketplacePlugin,
		MarketplacePluginDetail,
		PluginOperation
	} from '#lib/api/types.ts';
	import type { PageData } from './$types';

	let { data }: { data: PageData } = $props();

	let query = $state('');
	let chip = $state<EntryChip | ''>('');
	let refreshing = $state(false);
	let sending = $state(false);
	/** What the install dialog is about; `null` from a repository, `undefined` closed. */
	let installing = $state<MarketplacePluginDetail | null | undefined>(undefined);

	const canManage = $derived(auth.can('plugin:manage'));
	const problems = $derived(
		data.registries.flatMap((r) => r.problems.map((p) => `${r.name}: ${p}`))
	);
	const fetched = $derived(
		data.registries
			.map((r) => {
				if (!r.fetched_at) return `${r.name}, not fetched`;
				const at = splitDateTime(r.fetched_at);
				return `${r.name}, fetched ${at.date} ${at.time}`;
			})
			.join('\n')
	);

	// ---- plugin operations ----
	const operations = new PluginOperations(fetch, async (op, outcome) => {
		toasts.push(outcomeToast(op, outcome));
		await Promise.all([invalidate('malbox:marketplace'), invalidate('malbox:plugins')]);
	});
	onMount(() => {
		if (canManage) operations.resume().catch(() => {});
		return () => operations.close();
	});

	// ---- the list ----
	const entries = $derived.by(() => {
		const merged = mergeEntries(data.plugins, data.loaded);
		const known = new Set(merged.map((e) => e.name));
		const pending = operations.list.filter((o) => !known.has(o.op.plugin));
		return [...merged, ...pending.map((o) => pendingEntry(o.op.plugin))];
	});
	const matched = $derived(entries.filter((e) => matches(e, query.trim())));
	const shown = $derived(matched.filter((e) => inChip(e, chip)));
	const groups = $derived(
		groupEntries(shown, (e) => !!operationOf(e) && operations.isBusy(e.name))
	);
	const installedCount = $derived(entries.filter((e) => e.installed).length);
	const chips = $derived(
		(
			[
				['host', 'Host'],
				['guest', 'Guest'],
				['community', 'Community']
			] as const
		)
			.filter(([id]) => id !== 'community' || entries.some((e) => inChip(e, id)))
			.map(([id, label]) => ({
				id,
				label,
				count: matched.filter((e) => inChip(e, id)).length
			}))
	);

	/**
	 * Operations name the plugin only: of same-named entries, the one it is on
	 * is the installed one, else the first.
	 */
	function operationOf(e: Entry) {
		const found = operations.of(e.name);
		if (!found) return null;
		const twins = entries.filter((x) => x.name === e.name);
		return (twins.find((x) => x.installed) ?? twins[0])?.key === e.key ? found : null;
	}

	// ---- the picked plugin: the one in the URL, else the first shown ----
	const NAV = { 'data-sveltekit-replacestate': '', 'data-sveltekit-reset': 'false' } as const;
	const hrefOf = (key: string) => `/marketplace?plugin=${encodeURIComponent(key)}`;
	const pickedKey = $derived(page.url.searchParams.get('plugin'));
	const asked = $derived(entries.find((e) => e.key === pickedKey) ?? null);
	const picked = $derived(asked ?? groups[0]?.entries[0] ?? null);

	function show(name: string) {
		const e = entries.find((x) => x.name === name && operationOf(x)) ?? null;
		return goto(hrefOf(e?.key ?? name), { replace: true, reset: false });
	}
	/** The entry for a required plugin: the installed one of that name, else any. */
	function requiredHref(name: string): string | null {
		const twins = entries.filter((e) => e.name === name);
		const e = twins.find((x) => x.installed) ?? twins[0];
		return e ? hrefOf(e.key) : null;
	}

	let detail = $state<MarketplacePluginDetail | null>(null);
	let detailError = $state<string | null>(null);
	const listed = $derived(picked?.listed ?? null);
	const isFor = (d: MarketplacePluginDetail | null, p: MarketplacePlugin | null) =>
		!!d && !!p && d.plugin.name === p.name && d.plugin.registry === p.registry;
	const detailFor = $derived(isFor(detail, listed) ? detail : null);
	$effect(() => {
		const plugin = listed;
		detailError = null;
		// What is shown for this plugin stays until the new answer is in.
		if (!untrack(() => isFor(detail, plugin))) detail = null;
		if (!plugin) return;
		let stale = false;
		getMarketplacePlugin(fetch, plugin.registry, plugin.name).then(
			(d) => {
				if (!stale) detail = d;
			},
			(err) => {
				if (!stale) detailError = isApiError(err) ? err.message : 'Could not load its releases.';
			}
		);
		return () => {
			stale = true;
		};
	});

	// ---- actions ----
	async function start(run: () => Promise<PluginOperation>, failure: string) {
		if (sending) return;
		sending = true;
		try {
			const op = await run();
			operations.follow(op, run);
			await show(op.plugin);
		} catch (err) {
			toasts.push({ kind: 'error', message: isApiError(err) ? err.message : failure });
		} finally {
			sending = false;
		}
	}
	function install(e: Entry) {
		const request = e.listed && installPlan(e.listed).request;
		if (request) void start(() => installPlugin(fetch, request), 'Install failed.');
	}
	const update = (e: Entry) =>
		start(() => updatePlugin(fetch, { plugin: e.name }), 'Update failed.');
	const remove = (e: Entry) => start(() => removePlugin(fetch, e.name), 'Removal failed.');
	function retry(e: Entry) {
		const again = operationOf(e)?.retry;
		if (again) void start(again, 'Could not start it again.');
	}

	async function handleRefresh() {
		if (refreshing) return;
		refreshing = true;
		try {
			const reports = await refreshRegistries(fetch);
			const failed = reports.filter((r) => r.error !== null);
			for (const r of failed) {
				toasts.push({ kind: 'error', message: `Registry ${r.name}: ${r.error}` });
			}
			if (failed.length === 0) toasts.push({ kind: 'success', message: 'Registries refreshed.' });
			await invalidate('malbox:marketplace');
		} catch (err) {
			const msg = isApiError(err) ? err.message : 'Refresh failed.';
			toasts.push({ kind: 'error', message: msg });
		} finally {
			refreshing = false;
		}
	}

	const BUTTON =
		'inline-flex h-8 items-center gap-1.5 rounded-lg border border-[var(--color-border)] px-3 text-[13px] font-medium text-[var(--color-text-primary)] transition-colors hover:bg-[var(--color-bg-tertiary)] focus-visible:outline-2 focus-visible:outline-[var(--color-accent)] disabled:opacity-50';
</script>

<div class="mx-auto max-w-7xl">
	<div class="mb-6 flex flex-wrap items-start justify-between gap-x-4 gap-y-3">
		<div class="min-w-0">
			<h1 class="heading-1">Marketplace</h1>
			<p class="page-subtitle">
				{entries.length}
				{entries.length === 1 ? 'plugin' : 'plugins'}, {installedCount} installed
			</p>
		</div>
		{#if canManage}
			<div class="flex flex-wrap gap-2">
				<button
					type="button"
					class={BUTTON}
					title={fetched}
					disabled={refreshing}
					onclick={handleRefresh}
				>
					<RefreshCwIcon
						size={14}
						class="text-[var(--color-text-secondary)] {refreshing
							? 'motion-safe:animate-spin'
							: ''}"
					/>Refresh
				</button>
				<button type="button" class={BUTTON} onclick={() => (installing = null)}>
					<PlusIcon size={15} class="text-[var(--color-text-secondary)]" />Install from repository
				</button>
			</div>
		{/if}
	</div>

	{#each problems as problem (problem)}
		<p class="mb-3 text-[13px] text-amber-300">{problem}</p>
	{/each}

	{#if entries.length === 0}
		<p class="text-sm text-[var(--color-text-secondary)]">No registry has been fetched yet.</p>
	{:else}
		<div class="market">
			<FindBar
				bind:query
				placeholder="Find by name, tool or keyword"
				label="Find plugins"
				total={matched.length}
				{chips}
				bind:chip
			/>
			<div class="body" class:asked>
				<div class="list">
					{#if shown.length === 0}
						<div class="none">
							<span>No plugins match{query.trim() ? ` “${query.trim()}”` : ''}.</span>
							<button
								type="button"
								class={BUTTON}
								onclick={() => {
									query = '';
									chip = '';
								}}>Clear filters</button
							>
						</div>
					{/if}
					{#each groups as g (g.id)}
						<h2 class="gh">{g.label}<span>{g.entries.length}</span></h2>
						{#each g.entries as e (e.key)}
							{@const running = operationOf(e)}
							<a
								href={hrefOf(e.key)}
								class="row"
								class:on={picked?.key === e.key}
								aria-current={picked?.key === e.key ? 'true' : undefined}
								{...NAV}
							>
								<PluginTile kind={e.kind} />
								<span class="tx">
									<span class="nm">{e.name}</span>
									{#if running?.view.outcome}
										<span class="ds bad">{failureLine(running.op.kind, running.view)}</span>
									{:else if running}
										<span class="ds now">{statusLine(running.op.kind, running.view)}</span>
										<ProgressTrack percent={percentOf(running.view.progress)} />
									{:else}
										<span class="ds">{e.description}</span>
									{/if}
								</span>
								<span class="cell">
									{#if e.type === 'host'}
										<ServerIcon size={14} strokeWidth={1.75} />Host
									{:else if e.type === 'guest'}
										<MonitorIcon size={14} strokeWidth={1.75} />Guest
									{/if}
								</span>
								<span class="cell ver" title={e.version ?? undefined}>
									{#if e.updatable && e.listed?.latest}
										{e.version} → {e.listed.latest.version}
									{:else}
										{e.version ?? (e.listed ? 'No release' : '')}
									{/if}
								</span>
							</a>
						{/each}
					{/each}
				</div>
				{#if picked}
					{@const e = picked}
					<aside aria-label="Details">
						{#key e.key}
							<PluginDetails
								entry={e}
								detail={detailFor}
								{detailError}
								operation={operationOf(e)}
								{canManage}
								{sending}
								listHref="/marketplace"
								hrefOf={requiredHref}
								oninstall={() => install(e)}
								onoptions={() => (installing = detailFor ?? undefined)}
								onupdate={() => void update(e)}
								onremove={() => void remove(e)}
								onretry={() => retry(e)}
								ondismiss={() => operations.dismiss(e.name)}
							/>
						{/key}
					</aside>
				{/if}
			</div>
		</div>
	{/if}
</div>

{#if canManage}
	<InstallDialog
		open={installing !== undefined}
		plugin={installing ?? null}
		onclose={() => (installing = undefined)}
		onstarted={(op, request) => {
			operations.follow(op, () => installPlugin(fetch, request));
			void show(op.plugin);
		}}
	/>
{/if}

<style>
	.market {
		container-type: inline-size;
		font-size: 13px;
		line-height: 18px;
		color: var(--color-text-primary);
	}
	.list {
		min-width: 0;
		padding-bottom: 12px;
	}
	.gh {
		display: flex;
		align-items: baseline;
		gap: 7px;
		padding: 16px 10px 6px;
		font-size: 12px;
		line-height: 16px;
		font-weight: 500;
		color: var(--color-text-secondary);
	}
	.gh:first-child {
		padding-top: 6px;
	}
	.gh span {
		font-weight: 400;
	}
	.row {
		display: grid;
		grid-template-columns: 36px minmax(0, 1fr) 68px 96px;
		align-items: center;
		column-gap: 12px;
		min-height: 54px;
		padding: 4px 10px;
		border-radius: 10px;
	}
	.row:hover {
		background: var(--color-bg-secondary);
	}
	.row.on {
		background: var(--color-bg-card);
	}
	.row:focus-visible {
		outline: 2px solid var(--color-accent);
		outline-offset: -2px;
	}
	.tx {
		min-width: 0;
	}
	.nm,
	.ds {
		display: block;
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}
	.nm {
		font-size: 14px;
		line-height: 20px;
		font-weight: 500;
	}
	.ds,
	.cell {
		color: var(--color-text-secondary);
	}
	.now {
		color: var(--color-text-primary);
	}
	.bad {
		color: #fca5a5;
	}
	.cell {
		display: flex;
		align-items: center;
		gap: 6px;
		white-space: nowrap;
	}
	.ver {
		display: block;
		overflow: hidden;
		text-overflow: ellipsis;
	}
	.none {
		display: flex;
		align-items: center;
		gap: 12px;
		padding: 20px 10px;
		color: var(--color-text-secondary);
	}
	aside {
		min-width: 0;
	}
	@container (min-width: 820px) {
		.body {
			display: grid;
			grid-template-columns: minmax(0, 1fr) 400px;
			margin-top: 4px;
		}
		.list {
			padding-right: 16px;
		}
		aside {
			padding: 4px 0 24px 24px;
			border-left: 1px solid var(--color-border);
		}
	}
	/* Too narrow for both: an opened plugin takes the list's place. */
	@container (max-width: 819px) {
		.body {
			--details-back: inline-flex;
		}
		.body:not(.asked) aside,
		.asked .list {
			display: none;
		}
		.body:not(.asked) .row.on:not(:hover) {
			background: none;
		}
		.asked aside {
			padding-top: 8px;
		}
	}
	@container (max-width: 560px) {
		.row {
			grid-template-columns: 36px minmax(0, 1fr);
		}
		.cell {
			display: none;
		}
	}
</style>
