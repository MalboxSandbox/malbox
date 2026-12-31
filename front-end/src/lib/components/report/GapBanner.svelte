<script lang="ts">
	import { ChevronRightIcon, CircleDashedIcon } from '@lucide/svelte';
	import type { TaskGap } from '#lib/api/types.ts';
	import { GROUPS_SHOWN, gapCount, groupGaps } from '#lib/report/gaps.ts';

	/** Where a gap's file, job or report section is; each null when the page does not show it. */
	export interface GapLinks {
		section: string | null;
		file: { href: string; name: string } | null;
		job: number | null;
	}

	/**
	 * What the run's results are missing, by reason. A reason with several gaps
	 * starts folded, and so do the reasons past the first few: a run can have
	 * dozens. `compact` starts as one line that opens the list in place.
	 */
	interface Props {
		/** Not empty. */
		gaps: TaskGap[];
		compact?: boolean;
		/** The results hold a detection, so the missing data did not hide everything. */
		detected: boolean;
		/** The plugin, and the tool within it, a gap is about; null when it names none. */
		sourceName: (gap: TaskGap) => string | null;
		links: (gap: TaskGap) => GapLinks;
		onOpenJob: (id: number) => void;
	}
	let { gaps, compact = false, detected, sourceName, links, onOpenJob }: Props = $props();

	const groups = $derived(groupGaps(gaps));
	/** The list is open under the `compact` line. */
	let listed = $state(false);
	let unfolded = $state(false);
	/** Keys of the groups that list their gaps. */
	let open = $state<string[]>([]);
	const shown = $derived(unfolded ? groups : groups.slice(0, GROUPS_SHOWN));

	/** The plugins of a folded group, the first few by name. */
	function sources(list: TaskGap[]): string {
		const names = [...new Set(list.flatMap((g) => sourceName(g) ?? []))];
		return names.length > 3
			? `${names.slice(0, 3).join(', ')} and ${names.length - 3} more`
			: names.join(', ');
	}
	function toggle(key: string) {
		open = open.includes(key) ? open.filter((k) => k !== key) : [...open, key];
	}

	const FOCUS = 'focus-visible:outline-2 focus-visible:outline-[var(--color-accent)]';
	const LINK = `rounded font-medium text-[var(--color-accent-hover)] hover:underline ${FOCUS}`;
</script>

{#snippet raise(setting: string)}
	<span class="whitespace-nowrap"
		>Raise <code
			class="rounded bg-[var(--color-bg-card)] px-1.5 py-0.5 text-xs text-[var(--color-text-primary)]"
			>{setting}</code
		></span
	>
{/snippet}

<!-- Who a gap is about, how much it affects and where to look. -->
{#snippet facts(gap: TaskGap, setting: string | null)}
	{@const to = links(gap)}
	{@const source = sourceName(gap)}
	{@const count = gapCount(gap)}
	<div class="flex flex-wrap items-center gap-x-3 gap-y-1 text-[var(--color-text-secondary)]">
		{#if source}<span>{source}</span>{/if}
		{#if count}<span class="tabular-nums">{count}</span>{/if}
		{#if setting}{@render raise(setting)}{/if}
		{#if to.section}<a href={to.section} class={LINK}>Open section</a>{/if}
		{#if to.file}<a href={to.file.href} class="{LINK} break-all">{to.file.name}</a>{/if}
		{#if to.job !== null}
			{@const job = to.job}
			<button type="button" onclick={() => onOpenJob(job)} class={LINK}>Show job</button>
		{/if}
	</div>
{/snippet}

<section
	aria-labelledby="gaps-title"
	class="mb-6 rounded-xl border border-amber-400/30 bg-amber-500/5 text-[13px] leading-5 {compact &&
	!listed
		? 'px-5 py-2.5'
		: 'p-5'}"
>
	<div class="flex items-start gap-3">
		<CircleDashedIcon class="mt-0.5 size-4.5 shrink-0 text-amber-400" aria-hidden="true" />
		<div class="min-w-0 flex-1">
			<div class="flex flex-wrap items-baseline gap-x-3 gap-y-1">
				<h2 id="gaps-title" class={compact && !listed ? 'heading-4' : 'heading-3'}>
					This analysis is incomplete{#if compact && !listed}<span
							class="font-normal text-[var(--color-text-secondary)]"
							>: {groups.length} {groups.length === 1 ? 'reason' : 'reasons'}</span
						>{/if}
				</h2>
				{#if compact}
					<button
						type="button"
						aria-expanded={listed}
						aria-controls="gaps-list"
						onclick={() => (listed = !listed)}
						class="ml-auto {LINK}">{listed ? 'Hide details' : 'Show details'}</button
					>
				{/if}
			</div>
			<div id="gaps-list" hidden={compact && !listed}>
				<p class="text-[var(--color-text-secondary)]">
					Some data was cut off, lost or never collected.
					{detected
						? 'Some behaviour or detections may be missing.'
						: 'A missing detection may be due to that.'}
				</p>
				<ul class="report-list mt-3 border-t border-[var(--color-border)]/60">
					{#each shown as group (group.key)}
						<li class="py-2.5 last:pb-0">
							{#if group.gaps.length === 1}
								<p class="break-words text-[var(--color-text-primary)]">
									<span class="font-medium">{group.label}:</span>
									<span class="text-[var(--color-text-secondary)]">{group.gaps[0].message}</span>
								</p>
								{@render facts(group.gaps[0], group.setting)}
							{:else}
								{@const on = open.includes(group.key)}
								<div class="flex flex-wrap items-center gap-x-3 gap-y-1">
									<button
										type="button"
										aria-expanded={on}
										onclick={() => toggle(group.key)}
										class="-ml-1 inline-flex items-center gap-1 rounded pr-1 text-left font-medium text-[var(--color-text-primary)] transition-colors hover:bg-[var(--color-bg-tertiary)] {FOCUS}"
									>
										<ChevronRightIcon
											class="size-4 shrink-0 text-[var(--color-text-secondary)] transition-transform duration-100 {on
												? 'rotate-90'
												: ''}"
											aria-hidden="true"
										/>
										{group.label}
										<span class="font-normal tabular-nums text-[var(--color-text-secondary)]"
											>{group.gaps.length} times</span
										>
									</button>
									{#if !on}
										<span class="text-[var(--color-text-secondary)]">{sources(group.gaps)}</span>
									{/if}
									{#if group.setting}
										<span class="text-[var(--color-text-secondary)]"
											>{@render raise(group.setting)}</span
										>
									{/if}
								</div>
								{#if on}
									<ul class="mt-1.5 flex flex-col gap-2 pl-4">
										{#each group.gaps as gap, i (i)}
											<li>
												<p class="break-words text-[var(--color-text-primary)]">{gap.message}</p>
												{@render facts(gap, null)}
											</li>
										{/each}
									</ul>
								{/if}
							{/if}
						</li>
					{/each}
				</ul>
				{#if groups.length > GROUPS_SHOWN}
					<button
						type="button"
						aria-expanded={unfolded}
						onclick={() => (unfolded = !unfolded)}
						class="mt-3 {LINK}"
						>{unfolded
							? 'Show fewer'
							: `Show ${groups.length - GROUPS_SHOWN} more ${
									groups.length - GROUPS_SHOWN === 1 ? 'reason' : 'reasons'
								}`}</button
					>
				{/if}
			</div>
		</div>
	</div>
</section>
