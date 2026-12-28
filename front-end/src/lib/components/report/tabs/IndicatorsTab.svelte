<script lang="ts">
	import type { Indicator, TaskIndicator, Ttp } from '#lib/api/types.ts';
	import {
		INDICATOR_CATEGORIES,
		kindCategory,
		kindLabel,
		type IndicatorCategory
	} from '#lib/indicators/kinds.ts';
	import { SvelteSet } from 'svelte/reactivity';
	import { contextmenu } from '#lib/actions/contextmenu.ts';
	import CopyButton from '#lib/components/ui/CopyButton.svelte';
	import FindBar from '../FindBar.svelte';
	import SourceChip from '../SourceChip.svelte';
	import TabHeader from '../TabHeader.svelte';
	import VerdictPill from '../VerdictPill.svelte';
	import IndicatorGraph from '#lib/components/indicators/graph/IndicatorGraph.svelte';
	import type { Graph } from '#lib/indicators/graph/model.ts';

	/** Every indicator and technique of the run, with the plugin that reported it. */
	interface Props {
		indicators: Indicator[];
		ttps: Ttp[];
		indicatorSources: Map<string, string>;
		ttpSources: Map<string, string>;
		/** The run's stored indicators by `kind\u001fcanonical value`, with their live verdict. */
		live?: Map<string, TaskIndicator>;
		/** The sample and its indicators as a graph; offers the Graph view when given. */
		graph?: Graph;
	}
	let { indicators, ttps, indicatorSources, ttpSources, live, graph }: Props = $props();

	let view = $state<'list' | 'graph'>('list');

	// Report values are raw; stored ones are canonical. Case folding covers the
	// common difference; other forms (such as IPv6 compression) show no intel.
	function liveOf(ind: Indicator): TaskIndicator | undefined {
		if (!live) return undefined;
		const value = ind.value.trim();
		return (
			live.get(`${ind.kind}\u001f${value.toLowerCase()}`) ?? live.get(`${ind.kind}\u001f${value}`)
		);
	}

	function changesTitle(t: TaskIndicator): string {
		return t.changes
			.map((c) => `${c.connector}: ${c.analysis_verdict ?? 'none'} → ${c.live_verdict ?? 'none'}`)
			.join('\n');
	}

	type Chip = IndicatorCategory | 'attack';
	type Sort = 'notable' | 'value' | 'kind';
	const SORTS: readonly { id: Sort; label: string }[] = [
		{ id: 'notable', label: 'Notable first' },
		{ id: 'value', label: 'Value' },
		{ id: 'kind', label: 'Kind' }
	];
	const SHORT: Record<IndicatorCategory, string> = {
		network: 'Network',
		system: 'Host',
		filesystem: 'Files',
		hash: 'Hashes',
		symbol: 'Imports',
		certificate: 'Certificates',
		detection: 'Detections',
		attribution: 'Attribution',
		other: 'Other'
	};
	/** Rows shown in a group before "Show more", when nothing narrows the list. */
	const ROWS_SHOWN = 10;
	const VERDICT_RANK: Record<string, number> = { malicious: 3, suspicious: 2, unknown: 1 };

	let query = $state('');
	let chip = $state<Chip | ''>('');
	let sort = $state<Sort>('notable');
	const more = new SvelteSet<string>();

	const q = $derived(query.trim().toLowerCase());
	const narrowed = $derived(q !== '' || chip !== '');
	const has = (parts: (string | null | undefined)[]) =>
		parts.some((p) => p?.toLowerCase().includes(q));
	const matched = $derived(
		q
			? indicators.filter((i) =>
					has([i.value, i.kind, kindLabel(i.kind), i.context, indicatorSources.get(i.value)])
				)
			: indicators
	);
	const matchedTtps = $derived(
		q ? ttps.filter((t) => has([t.id, t.name, t.evidence, ttpSources.get(t.id)])) : ttps
	);

	/** Notable: worst live verdict first, otherwise as reported. */
	function order(a: Indicator, b: Indicator): number {
		if (sort === 'value') return a.value.localeCompare(b.value);
		if (sort === 'kind')
			return kindLabel(a.kind).localeCompare(kindLabel(b.kind)) || a.value.localeCompare(b.value);
		const rank = (i: Indicator) => VERDICT_RANK[liveOf(i)?.verdict ?? ''] ?? 0;
		return rank(b) - rank(a);
	}

	const groups = $derived(
		INDICATOR_CATEGORIES.map((c) => ({
			...c,
			all: indicators.filter((i) => kindCategory(i.kind) === c.key).length,
			items: matched.filter((i) => kindCategory(i.kind) === c.key).sort(order)
		})).filter((g) => g.all > 0)
	);
	const chips = $derived<{ id: Chip; label: string; count: number }[]>([
		...groups.map((g) => ({ id: g.key, label: SHORT[g.key], count: g.items.length })),
		...(ttps.length ? [{ id: 'attack' as const, label: 'ATT&CK', count: matchedTtps.length }] : [])
	]);
	const shownGroups = $derived(
		chip === 'attack' ? [] : groups.filter((g) => g.items.length && (!chip || g.key === chip))
	);
	const shownTtps = $derived(!chip || chip === 'attack' ? matchedTtps : []);
	const shownCount = $derived(shownGroups.reduce((n, g) => n + g.items.length, 0));

	function limit<T>(key: string, list: T[]): T[] {
		return narrowed || more.has(key) ? list : list.slice(0, ROWS_SHOWN);
	}
	function toggle(key: string) {
		if (more.has(key)) more.delete(key);
		else more.add(key);
	}

	function attackUrl(id: string): string {
		return `https://attack.mitre.org/techniques/${id.replace('.', '/')}/`;
	}
</script>

{#snippet viewSwitch()}
	<span role="group" aria-label="View" class="switch">
		{#each [['list', 'List'], ['graph', 'Graph']] as const as [id, label] (id)}
			<button type="button" aria-pressed={view === id} onclick={() => (view = id)}>{label}</button>
		{/each}
	</span>
{/snippet}

{#snippet more_button(key: string, total: number)}
	{#if !narrowed && total > ROWS_SHOWN}
		<button type="button" class="more" onclick={() => toggle(key)}
			>{more.has(key) ? 'Show fewer' : `Show ${total - ROWS_SHOWN} more`}</button
		>
	{/if}
{/snippet}

<div class="flex flex-col gap-3">
	<!-- The List / Graph switch sits in the find bar; the graph has no find bar, so there it gets its own row. -->
	{#if view === 'graph' && graph && indicators.length}<TabHeader actions={viewSwitch} />{/if}

	{#if indicators.length === 0 && ttps.length === 0}
		<p class="pt-4 text-sm text-[var(--color-text-secondary)]">
			No indicators or techniques were reported.
		</p>
	{:else if view === 'graph' && graph}
		<IndicatorGraph {graph} height={600} />
	{:else}
		<div class="indicators">
			<FindBar
				bind:query
				placeholder="Find by value, kind or context"
				label="Find indicators"
				total={matched.length + matchedTtps.length}
				{chips}
				bind:chip
				sorts={SORTS}
				bind:sort
				tools={graph && indicators.length ? viewSwitch : undefined}
			/>

			{#if shownCount === 0 && shownTtps.length === 0}
				<div class="none">
					<span>No indicators match{q ? ` “${query.trim()}”` : ''}.</span>
					<button
						type="button"
						class="btn"
						onclick={() => {
							query = '';
							chip = '';
						}}>Clear filters</button
					>
				</div>
			{/if}

			{#if shownGroups.length}
				<div id="section-ind-iocs" class="scroll-mt-6 overflow-x-auto">
					<table class="w-full min-w-[760px] border-collapse text-[13px] leading-5">
						<thead>
							<tr class="text-left text-xs font-medium text-[var(--color-text-secondary)]">
								<th class="py-2 pr-4 font-medium">Value</th>
								<th class="py-2 pr-4 font-medium">Kind</th>
								<th class="py-2 pr-4 font-medium">Intel</th>
								<th class="py-2 pr-4 font-medium">Context</th>
								<th class="py-2 font-medium">Reported by</th>
							</tr>
						</thead>
						{#each shownGroups as g (g.key)}
							<tbody>
								<tr>
									<td colspan="5" class="gh">{g.label}<span>{g.items.length}</span></td>
								</tr>
								{#each limit(g.key, g.items) as ind, i (ind.kind + ':' + ind.value + ':' + i)}
									{@const known = liveOf(ind)}
									<tr class="border-b border-[var(--color-border)]/35">
										<td class="py-2.5 pr-4">
											<span class="flex items-center gap-1.5">
												<span
													class="break-all text-[var(--color-text-primary)]"
													use:contextmenu={{
														type: 'indicator',
														value: ind.value,
														subtype: ind.kind
													}}>{ind.value}</span
												>
												<CopyButton value={ind.value} size="sm" />
											</span>
										</td>
										<td class="whitespace-nowrap py-2.5 pr-4">
											<span
												class="inline-flex h-5 items-center rounded-md bg-[var(--color-bg-card)] px-1.5 text-xs font-medium text-[var(--color-text-secondary)]"
												>{kindLabel(ind.kind)}</span
											>
										</td>
										<td class="whitespace-nowrap py-2.5 pr-4">
											{#if known}
												<span class="flex items-center gap-1.5">
													<VerdictPill classification={known.verdict} score={known.score} />
													{#if known.changes.length > 0}
														<span
															class="inline-flex h-5 items-center rounded-md bg-amber-500/15 px-1.5 text-xs font-medium text-amber-200"
															title={changesTitle(known)}>changed</span
														>
													{/if}
												</span>
											{/if}
										</td>
										<td class="py-2.5 pr-4 text-[var(--color-text-secondary)]"
											>{ind.context ?? ''}</td
										>

										<td class="whitespace-nowrap py-2.5">
											{#if indicatorSources.get(ind.value)}
												<SourceChip variant="inline" source={indicatorSources.get(ind.value)!} />
											{/if}
										</td>
									</tr>
								{/each}
								{#if !narrowed && g.items.length > ROWS_SHOWN}
									<tr>
										<td colspan="5">{@render more_button(g.key, g.items.length)}</td>
									</tr>
								{/if}
							</tbody>
						{/each}
					</table>
				</div>
			{/if}

			{#if shownTtps.length}
				<div id="section-ind-attack" class="scroll-mt-6 overflow-x-auto">
					<table class="w-full min-w-[760px] border-collapse text-[13px] leading-5">
						<thead>
							<tr>
								<td colspan="3" class="gh">MITRE ATT&CK<span>{shownTtps.length}</span></td>
							</tr>
						</thead>
						<tbody>
							{#each limit('attack', shownTtps) as t (t.id)}
								<tr class="border-b border-[var(--color-border)]/35">
									<td class="py-2.5 pr-4">
										<span class="flex items-center gap-2.5">
											<a
												href={attackUrl(t.id)}
												target="_blank"
												rel="noopener"
												class="inline-flex h-5 shrink-0 items-center rounded-md bg-[var(--color-bg-card)] px-1.5 text-xs font-medium text-[var(--color-text-primary)] hover:text-[var(--color-accent-hover)]"
												>{t.id}</a
											>
											<span class="text-[var(--color-text-primary)]">{t.name}</span>
										</span>
									</td>
									<td class="py-2.5 pr-4 text-[var(--color-text-secondary)]">{t.evidence ?? ''}</td>

									<td class="whitespace-nowrap py-2.5">
										{#if ttpSources.get(t.id)}<SourceChip
												variant="inline"
												source={ttpSources.get(t.id)!}
											/>{/if}
									</td>
								</tr>
							{/each}
							{#if !narrowed && shownTtps.length > ROWS_SHOWN}
								<tr>
									<td colspan="3">{@render more_button('attack', shownTtps.length)}</td>
								</tr>
							{/if}
						</tbody>
					</table>
				</div>
			{/if}
		</div>
	{/if}
</div>

<style>
	.switch {
		display: flex;
		gap: 2px;
		padding: 2px;
		border-radius: 8px;
		background: var(--color-bg-secondary);
	}
	.switch button {
		height: 26px;
		padding: 0 12px;
		border-radius: 6px;
		font-size: 12px;
		font-weight: 500;
		color: var(--color-text-secondary);
	}
	.switch button:hover {
		color: var(--color-text-primary);
	}
	.switch button[aria-pressed='true'] {
		background: var(--color-bg-card);
		color: var(--color-text-primary);
	}
	.indicators {
		padding-bottom: 12px;
	}
	.gh {
		padding: 14px 0 6px;
		font-size: 12px;
		font-weight: 600;
		line-height: 18px;
		color: var(--color-text-primary);
	}
	.gh span {
		margin-left: 8px;
		font-weight: 400;
		color: var(--color-text-secondary);
		font-variant-numeric: tabular-nums;
	}
	.none {
		display: flex;
		align-items: center;
		gap: 12px;
		padding: 20px 0 12px;
		font-size: 13px;
		color: var(--color-text-secondary);
	}
	.btn {
		display: inline-flex;
		align-items: center;
		height: 32px;
		padding: 0 12px;
		border: 1px solid var(--color-border);
		border-radius: 8px;
		font-size: 12px;
		font-weight: 500;
		color: var(--color-text-primary);
	}
	.btn:hover {
		background: var(--color-bg-secondary);
	}
	.more {
		height: 32px;
		margin: 4px 0 0 -8px;
		padding: 0 8px;
		border-radius: 8px;
		font-size: 12px;
		font-weight: 500;
		color: var(--color-text-secondary);
	}
	.more:hover {
		background: var(--color-bg-secondary);
		color: var(--color-text-primary);
	}
</style>
