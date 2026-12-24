<script lang="ts">
	import { CheckIcon, ChevronDownIcon, ListFilterIcon, MinusIcon, XIcon } from '@lucide/svelte';
	import {
		keepShown,
		shownLabel,
		sourcesByPlugin,
		toggleShown,
		type TabSource
	} from '#lib/report/model.ts';
	import Popover from '#lib/components/ui/Popover.svelte';

	/**
	 * Picks which plugins' results a tab shows. One button says what is shown
	 * and opens a list to tick; a plugin that ran more than once is one row
	 * with its runs under it.
	 */
	interface Props {
		sources: TabSource[];
		/** The reports shown, by key; null for all of them. */
		shown: ReadonlySet<string> | null;
		/** Shows the reports `keys`; null for all of them. */
		onchange: (keys: string[] | null) => void;
	}
	let { sources, shown, onchange }: Props = $props();

	let open = $state(false);
	let button: HTMLButtonElement | undefined = $state();

	const filtered = $derived(shown !== null);
	const rows = $derived(
		sourcesByPlugin(sources).flatMap((g) => [
			{ id: g.plugin, label: g.plugin, sources: g.sources, child: false },
			...(g.sources.length > 1
				? g.sources.map((s) => ({
						id: s.key,
						label: `from ${s.input ?? 'the sample'}`,
						sources: [s],
						child: true
					}))
				: [])
		])
	);

	function only(picked: TabSource[]) {
		open = false;
		button?.focus();
		onchange(
			keepShown(
				picked.map((s) => s.key),
				sources
			)
		);
	}
	function showAll() {
		open = false;
		button?.focus();
		onchange(null);
	}

	const FOCUS = 'focus-visible:outline-2 focus-visible:outline-[var(--color-accent)]';
	const QUIET = 'text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)]';
</script>

<div class="relative inline-flex">
	<div
		class="inline-flex items-center rounded-lg text-[13px] font-medium {filtered
			? 'bg-[var(--color-bg-card)]'
			: ''}"
	>
		<button
			bind:this={button}
			type="button"
			aria-haspopup="dialog"
			aria-expanded={open}
			aria-label="Plugins shown: {shownLabel(shown, sources)}"
			onclick={() => (open = !open)}
			class="inline-flex h-8 items-center gap-1.5 whitespace-nowrap rounded-lg pl-2 transition-colors {FOCUS} {filtered
				? 'pr-1 text-[var(--color-text-primary)]'
				: `pr-2 hover:bg-[var(--color-bg-tertiary)] ${open ? 'bg-[var(--color-bg-tertiary)] text-[var(--color-text-primary)]' : QUIET}`}"
		>
			<ListFilterIcon
				class="size-3.5 shrink-0 text-[var(--color-text-secondary)]"
				aria-hidden="true"
			/>
			{shownLabel(shown, sources)}
			{#if !filtered}
				<ChevronDownIcon
					class="size-3.5 shrink-0 text-[var(--color-text-secondary)]"
					aria-hidden="true"
				/>
			{/if}
		</button>
		{#if filtered}
			<button
				type="button"
				aria-label="Show all plugins"
				title="Show all plugins"
				onclick={showAll}
				class="flex h-8 w-7 items-center justify-center rounded-lg transition-colors {QUIET} {FOCUS}"
			>
				<XIcon class="size-3.5" aria-hidden="true" />
			</button>
		{/if}
	</div>

	{#if open}
		<Popover label="Plugins" width="w-80" onclose={() => (open = false)}>
			<div class="flex h-8 items-center px-2 font-semibold">
				Plugins
				{#if filtered}
					<button
						type="button"
						onclick={showAll}
						class="ml-auto rounded text-xs font-medium transition-colors {QUIET} {FOCUS}"
						>Show all</button
					>
				{/if}
			</div>
			<ul class="max-h-80 overflow-y-auto">
				{#each rows as row (row.id)}
					{@const on = shown
						? row.sources.filter((s) => shown.has(s.key)).length
						: row.sources.length}
					{@const all = on === row.sources.length}
					{@const sections = row.sources.reduce((n, s) => n + s.sections, 0)}
					<li
						class="group relative flex items-center rounded-lg transition-colors hover:bg-[var(--color-bg-tertiary)]"
					>
						<button
							type="button"
							role="checkbox"
							aria-checked={all ? 'true' : on > 0 ? 'mixed' : 'false'}
							onclick={() =>
								onchange(
									toggleShown(
										shown,
										row.sources.map((s) => s.key),
										sources
									)
								)}
							class="flex h-8 min-w-0 flex-1 items-center gap-2.5 rounded-lg pr-2 text-left {FOCUS} {row.child
								? 'pl-[34px]'
								: 'pl-2'}"
						>
							<span
								class="flex size-4 shrink-0 items-center justify-center rounded border {on > 0
									? 'border-[var(--color-accent)] bg-[var(--color-accent)] text-white'
									: 'border-[var(--color-text-secondary)]/60'}"
							>
								{#if all}
									<CheckIcon class="size-3" aria-hidden="true" />
								{:else if on > 0}
									<MinusIcon class="size-3" aria-hidden="true" />
								{/if}
							</span>
							<span
								class="min-w-0 flex-1 truncate {row.child
									? 'text-[var(--color-text-primary)]/80'
									: ''}">{row.label}</span
							>
							{#if sections > 0}
								<span class="text-xs tabular-nums text-[var(--color-text-secondary)]"
									>{sections}</span
								>
							{/if}
						</button>
						<button
							type="button"
							aria-label="Show only {row.child ? row.sources[0].label : row.label}"
							onclick={() => only(row.sources)}
							class="absolute right-1 h-6 rounded-md bg-[var(--color-bg-card)] px-2 text-xs font-medium opacity-0 focus-visible:opacity-100 group-hover:opacity-100 {FOCUS}"
							>Only</button
						>
					</li>
				{/each}
			</ul>
		</Popover>
	{/if}
</div>
