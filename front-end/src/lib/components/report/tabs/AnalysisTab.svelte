<script lang="ts">
	import { SvelteMap } from 'svelte/reactivity';
	import {
		isProcessTree,
		sectionView,
		type ReportSectionView,
		type TabContent
	} from '#lib/report/model.ts';
	import { buildProcessGraph, processCount } from '#lib/report/processes.ts';
	import type { ProcessViewMode } from '#lib/report/processLayout.ts';
	import type { SectionLoader } from '#lib/report/sectionLoader.svelte.ts';
	import ReportSection from '../ReportSection.svelte';
	import BlockRenderer from '../BlockRenderer.svelte';
	import ViewSwitch from '../processes/ViewSwitch.svelte';

	/**
	 * A tab of plugin results (Static, Dynamic, or a view a plugin added) as
	 * one page: every plugin's sections grouped by topic, then what didn't
	 * finish. Sections arrive as outlines; the blocks an outline left out load
	 * when their section is open and comes near the screen.
	 */
	interface Props {
		content: TabContent;
		loader: SectionLoader;
		/** What an empty tab says, e.g. while the run is still going. */
		emptyText: string;
		onOpenJobs: () => void;
	}
	let { content, loader, emptyText, onOpenJobs }: Props = $props();

	/** How each section with a process tree shows it. */
	const processViews = new SvelteMap<string, ProcessViewMode>();

	/** Calls `onNear` once `node` comes within a screen of the scrolled area. */
	function whenNear(node: HTMLElement, onNear: () => void) {
		const observer = new IntersectionObserver(
			(entries) => {
				if (entries.some((e) => e.isIntersecting)) onNear();
			},
			// The report scrolls inside <main>, so it is the root the margin applies to.
			{ root: node.closest('main'), rootMargin: '100% 0px' }
		);
		observer.observe(node);
		return { destroy: () => observer.disconnect() };
	}
</script>

<!-- `root` is the top-level section the full content loads with. -->
{#snippet section(s: ReportSectionView, level: number, root: ReportSectionView)}
	{@const tree = s.blocks.find(isProcessTree)}
	{@const count = tree?.nodes.length ? processCount(buildProcessGraph(tree.nodes)) : null}
	{#snippet viewSwitch()}
		<ViewSwitch
			value={processViews.get(s.anchor) ?? 'graph'}
			onchange={(v) => processViews.set(s.anchor, v)}
		/>
	{/snippet}
	<ReportSection
		id={s.anchor}
		title={s.title}
		meta={count ?? (level === 1 ? s.by : null)}
		actions={count ? viewSwitch : undefined}
		source={level === 1 ? s.source : null}
		collapsible
		collapsed={s.collapsed}
		{level}
	>
		<div class="flex flex-col gap-4">
			{#each s.blocks as block, i (i)}
				<BlockRenderer {block} artifacts={s.artifacts} processView={processViews.get(s.anchor)} />
			{/each}
			{#if s.omitted > 0}
				{@const error = loader.get(root.pluginName, root.id)?.error}
				<div
					use:whenNear={() => loader.request(root.pluginName, root.id)}
					class="flex min-h-24 items-center gap-3 rounded-lg border border-dashed border-[var(--color-border)] px-4 text-[13px] text-[var(--color-text-secondary)]"
				>
					{#if error}
						<span class="text-red-300">Couldn't load this section ({error}).</span>
						<button
							type="button"
							class="font-medium text-[var(--color-accent-hover)]"
							onclick={() => loader.request(root.pluginName, root.id)}>Retry</button
						>
					{:else}
						Loading…
					{/if}
				</div>
			{/if}
		</div>
		{#if s.children.length > 0}
			<div class="flex flex-col gap-8 border-l border-[var(--color-border)]/40 pl-5">
				{#each s.children as child (child.anchor)}
					{@render section(child, level + 1, root)}
				{/each}
			</div>
		{/if}
	</ReportSection>
{/snippet}

{#if content.topics.length === 0 && content.failed.length === 0}
	<p class="text-sm text-[var(--color-text-secondary)]">{emptyText}</p>
{:else}
	<div class="flex flex-col gap-16">
		{#if content.failed.length > 0}
			<section
				id="section-failed"
				class="flex scroll-mt-6 flex-wrap items-start gap-x-6 gap-y-3 rounded-xl border border-dashed border-[var(--color-border)] p-5"
			>
				<div class="flex min-w-0 flex-[1_1_320px] flex-col gap-2">
					<h2 class="text-sm font-semibold text-[var(--color-text-primary)]">
						{content.failed.length === 1
							? `${content.failed[0].label} didn't finish`
							: `${content.failed.length} analyzers didn't finish`}
					</h2>
					<p class="text-[13px] leading-5 text-[var(--color-text-secondary)]">
						They produced no results for this run. The rest of the analysis is unaffected.
					</p>
					{#if content.failed.length > 1 || content.failed[0].summary}
						<ul class="flex flex-col gap-1 text-[13px] text-[var(--color-text-secondary)]">
							{#each content.failed as f (f.key)}
								<li>
									<span class="font-medium text-[var(--color-text-primary)]">{f.label}</span
									>{#if f.summary}: {f.summary}{/if}
								</li>
							{/each}
						</ul>
					{/if}
				</div>
				<button
					type="button"
					onclick={onOpenJobs}
					class="inline-flex h-8 items-center rounded-lg border border-[var(--color-border)] px-3 text-[13px] font-medium text-[var(--color-text-primary)] transition-colors hover:bg-[var(--color-bg-tertiary)]"
				>
					View jobs
				</button>
			</section>
		{/if}

		{#each content.topics as topic (topic.id)}
			<section id="section-{topic.anchor}" class="flex scroll-mt-6 flex-col gap-10">
				<div class="flex items-baseline gap-3 border-b border-[var(--color-border)]/60 pb-3">
					<h2 class="text-xl font-semibold text-[var(--color-text-primary)]">{topic.label}</h2>
					<span class="text-xs text-[var(--color-text-secondary)]"
						>{topic.sections.length === 1 ? '1 section' : `${topic.sections.length} sections`}</span
					>
				</div>
				{#each topic.sections as s (s.anchor)}
					{@const full = loader.get(s.pluginName, s.id)?.section}
					{@render section(full ? sectionView(s, full) : s, 1, s)}
				{/each}
			</section>
		{/each}
	</div>
{/if}
