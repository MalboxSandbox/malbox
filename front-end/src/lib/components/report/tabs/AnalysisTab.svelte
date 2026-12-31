<script lang="ts">
	import { untrack } from 'svelte';
	import { SvelteMap } from 'svelte/reactivity';
	import {
		isProcessTree,
		sectionView,
		type ReportSectionView,
		type TabContent,
		type TopicView
	} from '#lib/report/model.ts';
	import { buildProcessGraph, processCount } from '#lib/report/processes.ts';
	import { summary } from '#lib/report/timeline.ts';
	import type { ProcessViewMode } from '#lib/report/processLayout.ts';
	import type { SectionLoader } from '#lib/report/sectionLoader.svelte.ts';
	import { isNeeded, type TopicFindings } from '#lib/report/findings/panels.ts';
	import ReportSection from '../ReportSection.svelte';
	import BlockRenderer from '../BlockRenderer.svelte';
	import ViewSwitch from '../processes/ViewSwitch.svelte';
	import Finding from '../findings/Finding.svelte';
	import { FindingLinks, setFindingLinks } from '../findings/state.svelte.ts';

	/**
	 * A tab of plugin results (Static, Dynamic, or a view a plugin added) as
	 * one page: every plugin's sections grouped by topic, then what didn't
	 * finish. Sections arrive as outlines; the blocks an outline left out load
	 * when their section is open and comes near the screen. Topics whose tables
	 * a finding component can draw (files, registry, network, detections) show
	 * as that, with whatever it does not cover below it.
	 */
	interface Props {
		content: TabContent;
		loader: SectionLoader;
		/** The finding components of this tab, by topic id. */
		findings: Map<string, TopicFindings>;
		/** What a section's data is missing, by its anchor. */
		incomplete: Map<string, string>;
		/** What an empty tab says, e.g. while the run is still going. */
		emptyText: string;
		onOpenJobs: () => void;
	}
	let { content, loader, findings, incomplete, emptyText, onOpenJobs }: Props = $props();

	const sample = $derived(
		[...findings.values()].find((f) => f.run)?.run?.sample ?? new Set<string>()
	);
	setFindingLinks(
		new FindingLinks(
			() => loader,
			() => sample
		)
	);

	/** Loads what a topic's finding component is made of. */
	function loadTopic(id: string) {
		for (const s of content.topics.find((t) => t.id === id)?.sections ?? []) {
			if (isNeeded(id, s)) loader.request(s.pluginKey, s.id);
		}
	}

	// A detection names what its process changed, which other topics hold.
	const inProcesses = $derived(
		findings.get('detections')?.set?.items.some((i) => i.path.length > 0) ?? false
	);
	$effect(() => {
		if (!inProcesses) return;
		untrack(() => ['registry', 'filesystem', 'network'].forEach(loadTopic));
	});

	/** How each section with a process tree shows it. */
	const processViews = new SvelteMap<string, ProcessViewMode>();

	/** What the sections a topic's component stands for are missing. */
	function missing(topic: TopicView, rest: ReportSectionView[]): string | null {
		const drawn = topic.sections.filter((s) => !rest.some((r) => r.anchor === s.anchor));
		return drawn.flatMap((s) => incomplete.get(s.anchor) ?? []).join('\n') || null;
	}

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
	{@const timeline = s.blocks.find((b) => b.type === 'timeline')}
	{@const count = tree?.nodes.length
		? processCount(buildProcessGraph(tree.nodes))
		: timeline?.events.length
			? summary(timeline.events)
			: null}
	{#snippet viewSwitch()}
		<ViewSwitch
			value={processViews.get(s.anchor) ?? 'graph'}
			onchange={(v) => processViews.set(s.anchor, v)}
		/>
	{/snippet}
	<ReportSection
		id={s.anchor}
		title={s.title}
		meta={count}
		actions={tree?.nodes.length ? viewSwitch : undefined}
		source={level === 1 ? s.source : null}
		incomplete={incomplete.get(s.anchor)}
		collapsible
		collapsed={s.collapsed}
		level={level + 3}
	>
		<div class="flex flex-col gap-4">
			{#each s.blocks as block, i (i)}
				<BlockRenderer {block} artifacts={s.artifacts} processView={processViews.get(s.anchor)} />
			{/each}
			{#if s.omitted > 0}
				{@const error = loader.get(root.pluginKey, root.id)?.error}
				<div
					use:whenNear={() => {
						// A failed section waits for Retry, or it would ask again each time it is drawn.
						if (!error) loader.request(root.pluginKey, root.id);
					}}
					class="flex min-h-24 items-center gap-3 rounded-lg border border-dashed border-[var(--color-border)] px-4 text-[13px] text-[var(--color-text-secondary)]"
				>
					{#if error}
						<span class="text-red-300">Couldn't load this section ({error}).</span>
						<button
							type="button"
							class="font-medium text-[var(--color-accent-hover)]"
							onclick={() => loader.request(root.pluginKey, root.id)}>Retry</button
						>
					{:else}
						Loading…
					{/if}
				</div>
			{/if}
		</div>
		{#if s.children.length > 0}
			<div class="flex flex-col gap-6 border-l border-[var(--color-border)]/40 pl-5">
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
	<div class="flex flex-col gap-8">
		{#if content.failed.length > 0}
			<section
				id="section-failed"
				class="flex scroll-mt-6 flex-wrap items-start gap-x-6 gap-y-3 rounded-xl border border-dashed border-[var(--color-border)] p-5"
			>
				<div class="flex min-w-0 flex-[1_1_320px] flex-col gap-2">
					<h3 class="heading-3">
						{content.failed.length === 1
							? `${content.failed[0].label} didn't finish`
							: `${content.failed.length} analyzers didn't finish`}
					</h3>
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
			{@const found = findings.get(topic.id)}
			<section id="section-{topic.anchor}" class="relative flex scroll-mt-6 flex-col gap-6">
				{#if found}
					<!-- Links to the sections the component stands for lead to the topic. -->
					{#each topic.sections.filter((s) => !found.rest.some((r) => r.anchor === s.anchor)) as s (s.anchor)}
						<span id="section-{s.anchor}" class="absolute top-0 scroll-mt-6"></span>
					{/each}
				{/if}
				{#if found?.set}
					{#key loader}<Finding
							set={found.set}
							label={topic.label}
							incomplete={missing(topic, found.rest)}
						/>{/key}
				{:else}
					<div class="-mb-3.5 flex items-baseline gap-2">
						<h3 class="heading-3">{topic.label}</h3>
						{#if !found?.loading}
							<span class="text-[13px] text-[var(--color-text-secondary)]"
								>{topic.sections.length === 1
									? '1 section'
									: `${topic.sections.length} sections`}</span
							>
						{/if}
					</div>
				{/if}
				{#if found?.loading}
					<div
						use:whenNear={() => loadTopic(topic.id)}
						class="flex min-h-24 items-center rounded-xl border border-[var(--color-border)]/60 px-4 text-[13px] text-[var(--color-text-secondary)]"
					>
						Loading…
					</div>
				{/if}
				{#if found}
					{#each found.rest as s (s.anchor)}{@render section(s, 1, s)}{/each}
				{:else}
					{#each topic.sections as s (s.anchor)}
						{@const full = loader.get(s.pluginKey, s.id)?.section}
						{@render section(full ? sectionView(s, full) : s, 1, s)}
					{/each}
				{/if}
			</section>
		{/each}
	</div>
{/if}
