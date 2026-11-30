<script lang="ts">
	import type { StageContent } from '#lib/report/model.ts';
	import ReportSection from '../ReportSection.svelte';
	import BlockRenderer from '../BlockRenderer.svelte';

	/**
	 * The Static or Dynamic analysis tab: every section the tab's plugins
	 * reported, each with the plugin it came from, then the plugins that failed.
	 */
	interface Props {
		content: StageContent;
		/** What an empty tab says, e.g. while the run is still going. */
		emptyText: string;
		onOpenJobs: () => void;
	}
	let { content, emptyText, onOpenJobs }: Props = $props();
</script>

<div class="flex flex-col gap-14">
	{#each content.sections as s (s.anchor)}
		<ReportSection id={s.anchor} title={s.title} source={s.source}>
			<div class="flex flex-col gap-4">
				{#each s.blocks as block, i (i)}
					<BlockRenderer {block} artifacts={s.artifacts} />
				{/each}
			</div>
		</ReportSection>
	{/each}

	{#each content.failed as f (f.anchor)}
		<ReportSection id={f.anchor} title={f.label} source={f.source}>
			<div
				class="flex flex-wrap items-center gap-x-6 gap-y-3 rounded-xl border border-dashed border-[var(--color-border)] p-5"
			>
				<span class="flex min-w-0 flex-[1_1_320px] flex-col gap-1">
					<span class="text-sm font-semibold text-[var(--color-text-primary)]"
						>{f.label} didn't finish</span
					>
					<span class="text-[13px] leading-5 text-[var(--color-text-secondary)]"
						>It produced no results for this run. The rest of the analysis is unaffected.</span
					>
				</span>
				<button
					type="button"
					onclick={onOpenJobs}
					class="inline-flex h-8 items-center rounded-lg border border-[var(--color-border)] px-3 text-[13px] font-medium text-[var(--color-text-primary)] transition-colors hover:bg-[var(--color-bg-tertiary)]"
				>
					View job
				</button>
			</div>
		</ReportSection>
	{/each}

	{#if content.sections.length === 0 && content.failed.length === 0}
		<p class="text-sm text-[var(--color-text-secondary)]">{emptyText}</p>
	{/if}
</div>
