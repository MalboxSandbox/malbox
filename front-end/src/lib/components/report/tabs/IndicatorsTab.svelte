<script lang="ts">
	import type { Indicator, TaskIndicator, Ttp } from '#lib/api/types.ts';
	import { kindCategory, kindLabel, type IndicatorCategory } from '#lib/indicators/kinds.ts';
	import { contextmenu } from '#lib/actions/contextmenu.ts';
	import CopyButton from '#lib/components/ui/CopyButton.svelte';
	import ReportSection from '../ReportSection.svelte';
	import SourceChip from '../SourceChip.svelte';
	import VerdictPill from '../VerdictPill.svelte';

	/** Every indicator and technique of the run, with the plugin that reported it. */
	interface Props {
		indicators: Indicator[];
		ttps: Ttp[];
		indicatorSources: Map<string, string>;
		ttpSources: Map<string, string>;
		/** The run's stored indicators by `kind\u001fcanonical value`, with their live verdict. */
		live?: Map<string, TaskIndicator>;
	}
	let { indicators, ttps, indicatorSources, ttpSources, live }: Props = $props();

	const CATEGORIES: { key: IndicatorCategory; label: string }[] = [
		{ key: 'network', label: 'Network' },
		{ key: 'system', label: 'Host' },
		{ key: 'filesystem', label: 'Files' },
		{ key: 'hash', label: 'Hashes' },
		{ key: 'detection', label: 'Detections' },
		{ key: 'attribution', label: 'Attribution' },
		{ key: 'other', label: 'Other' }
	];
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

	let filter = $state<IndicatorCategory | 'all'>('all');
	const groups = $derived(
		CATEGORIES.map((c) => ({
			...c,
			items: indicators.filter((i) => kindCategory(i.kind) === c.key)
		})).filter((g) => g.items.length > 0)
	);
	const shown = $derived(filter === 'all' ? groups : groups.filter((g) => g.key === filter));

	function attackUrl(id: string): string {
		return `https://attack.mitre.org/techniques/${id.replace('.', '/')}/`;
	}
</script>

<div class="flex flex-col gap-12">
	<ReportSection id="ind-iocs" title="Indicators of compromise" meta={String(indicators.length)}>
		{#snippet actions()}
			{#if groups.length > 1}
				<span
					role="group"
					aria-label="Filter indicators"
					class="flex gap-0.5 rounded-lg border border-[var(--color-border)]/60 p-0.5"
				>
					{#each [{ key: 'all' as const, label: 'All', count: indicators.length }, ...groups.map( (g) => ({ key: g.key, label: g.label, count: g.items.length }) )] as f (f.key)}
						<button
							type="button"
							aria-pressed={filter === f.key}
							onclick={() => (filter = f.key)}
							class="h-[26px] rounded-md px-2.5 text-xs font-medium transition-colors {filter ===
							f.key
								? 'bg-[var(--color-bg-card)] text-[var(--color-text-primary)]'
								: 'text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)]'}"
							>{f.label} {f.count}</button
						>
					{/each}
				</span>
			{/if}
		{/snippet}
		{#if indicators.length === 0}
			<p class="text-sm text-[var(--color-text-secondary)]">No indicators were reported.</p>
		{:else}
			<div class="overflow-x-auto">
				<table class="w-full min-w-[760px] border-collapse text-[13px] leading-5">
					<thead>
						<tr
							class="border-b border-[var(--color-border)]/60 text-left text-xs font-medium text-[var(--color-text-secondary)]"
						>
							<th class="py-2 pr-4 font-medium">Value</th>
							<th class="py-2 pr-4 font-medium">Kind</th>
							<th class="py-2 pr-4 font-medium">Intel</th>
							<th class="py-2 pr-4 font-medium">Context</th>
							<th class="py-2 font-medium">Reported by</th>
						</tr>
					</thead>
					{#each shown as g (g.key)}
						<tbody>
							<tr>
								<td
									colspan="5"
									class="pb-1.5 pt-5 text-[13px] font-semibold text-[var(--color-text-primary)]"
								>
									{g.label}
									<span class="ml-1 font-normal text-[var(--color-text-secondary)]"
										>{g.items.length}</span
									>
								</td>
							</tr>
							{#each g.items as ind, i (ind.kind + ':' + ind.value + ':' + i)}
								{@const intel = liveOf(ind)}
								<tr class="border-b border-[var(--color-border)]/35">
									<td class="py-2.5 pr-4">
										<span class="flex items-center gap-1.5">
											<span
												class="break-all text-[var(--color-text-primary)]"
												use:contextmenu={{ type: 'indicator', value: ind.value, subtype: ind.kind }}
												>{ind.value}</span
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
										{#if intel}
											<span class="flex items-center gap-1.5">
												<VerdictPill classification={intel.verdict} score={intel.score} />
												{#if intel.changes.length > 0}
													<span
														class="inline-flex h-5 items-center rounded-md bg-amber-500/15 px-1.5 text-xs font-medium text-amber-200"
														title={changesTitle(intel)}>changed</span
													>
												{/if}
											</span>
										{/if}
									</td>
									<td class="py-2.5 pr-4 text-[var(--color-text-secondary)]">{ind.context ?? ''}</td
									>
									<td class="whitespace-nowrap py-2.5">
										{#if indicatorSources.get(ind.value)}
											<SourceChip variant="inline" source={indicatorSources.get(ind.value)!} />
										{/if}
									</td>
								</tr>
							{/each}
						</tbody>
					{/each}
				</table>
			</div>
		{/if}
	</ReportSection>

	<ReportSection id="ind-attack" title="MITRE ATT&CK" meta={String(ttps.length)}>
		{#if ttps.length === 0}
			<p class="text-sm text-[var(--color-text-secondary)]">No techniques were reported.</p>
		{:else}
			<div class="overflow-x-auto">
				<table class="w-full min-w-[760px] border-collapse text-[13px] leading-5">
					<thead>
						<tr
							class="border-b border-[var(--color-border)]/60 text-left text-xs font-medium text-[var(--color-text-secondary)]"
						>
							<th class="py-2 pr-4 font-medium">Technique</th>
							<th class="py-2 pr-4 font-medium">Evidence</th>
							<th class="py-2 font-medium">Reported by</th>
						</tr>
					</thead>
					<tbody>
						{#each ttps as t (t.id)}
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
					</tbody>
				</table>
			</div>
		{/if}
	</ReportSection>
</div>
