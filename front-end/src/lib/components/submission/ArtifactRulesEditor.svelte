<script lang="ts">
	import { ArrowDownIcon, ArrowUpIcon, PlusIcon, Trash2Icon } from '@lucide/svelte';
	import type { ArtifactAction, ChildDetonate } from '#lib/api/types.ts';
	import {
		RULE_RELATIONS,
		analysesMatches,
		emptyRule,
		withOnlyMatching,
		type ArtifactRuleConfig,
		type RuleRelation
	} from '#lib/submission/config.ts';
	import type { Choice } from '#lib/submission/options.ts';
	import ListInput from './ListInput.svelte';
	import SelectMenu from './SelectMenu.svelte';

	interface Props {
		rules: ArtifactRuleConfig[];
		/** Whether the sample may detonate; detonation choices are hidden otherwise. */
		runs: boolean;
		/** Plugin names, suggested for the source and plugin fields. */
		plugins: string[];
		onchange: (rules: ArtifactRuleConfig[]) => void;
	}

	let { rules, runs, plugins, onchange }: Props = $props();

	let onlyMatching = $state<string[]>([]);

	const ACTIONS: { value: ArtifactAction; label: string }[] = [
		{ value: 'plugin', label: 'Plugin decides' },
		{ value: 'analyze', label: 'Analyze' },
		{ value: 'store', label: 'Store' },
		{ value: 'discard', label: 'Discard' }
	];
	const DETONATE: Choice[] = [
		{ value: 'auto', label: 'Automatic' },
		{ value: 'profile', label: 'When a profile matches' },
		{ value: 'submission', label: 'With submission settings' },
		{ value: 'never', label: 'Never' }
	];
	const REQUESTED: Choice[] = [
		{ value: '', label: 'Any' },
		{ value: 'true', label: 'Plugin asked' },
		{ value: 'false', label: 'Plugin did not ask' }
	];

	const INPUT =
		'h-9 w-full rounded-lg border border-[var(--color-border)] bg-[var(--color-bg-tertiary)] px-3 text-sm text-[var(--color-text-primary)] placeholder:text-[var(--color-text-secondary)] focus:border-[var(--color-accent)] focus:outline-none focus:ring-1 focus:ring-[var(--color-accent)] max-md:h-11 md:w-75';
	const ICON_BUTTON =
		'flex size-8 items-center justify-center rounded-md text-[var(--color-text-secondary)] transition-colors hover:bg-[var(--color-bg-card)] hover:text-[var(--color-text-primary)] disabled:pointer-events-none disabled:opacity-40';
	const LABEL = 'text-sm text-[var(--color-text-primary)]';

	function update(i: number, patch: Partial<ArtifactRuleConfig>) {
		onchange(rules.map((r, j) => (j === i ? { ...r, ...patch } : r)));
	}

	function move(i: number, by: number) {
		const j = i + by;
		if (j < 0 || j >= rules.length) return;
		onchange(rules.map((r, k) => (k === i ? rules[j] : k === j ? rules[i] : r)));
	}

	function toggleRelation(i: number, relation: RuleRelation) {
		const current = rules[i].relation;
		update(i, {
			relation: current.includes(relation)
				? current.filter((r) => r !== relation)
				: RULE_RELATIONS.filter((r) => r === relation || current.includes(r))
		});
	}

	function numberOrNull(e: Event & { currentTarget: HTMLInputElement }): number | null {
		const n = e.currentTarget.valueAsNumber;
		return Number.isFinite(n) && n >= 0 ? Math.round(n) : null;
	}

	function addOnlyMatching() {
		if (onlyMatching.length === 0) return;
		onchange(withOnlyMatching(rules, onlyMatching));
		onlyMatching = [];
	}

	const known = (entry: string) => plugins.length === 0 || plugins.includes(entry);
</script>

<h4 class="mt-5 mb-1 text-xs font-medium text-[var(--color-text-secondary)]">Artifact rules</h4>
<p class="mb-3 text-xs text-[var(--color-text-secondary)]">
	Rules are tried top to bottom for every file a plugin extracts, drops or outputs; the first rule
	whose conditions all hold decides. Files no rule matches follow the plugin's choice.
</p>

{#if runs}
	<div class="flex min-h-13 items-center gap-2 py-2 max-md:flex-wrap">
		<div class="min-w-0 flex-1">
			<div class={LABEL}>Only run files matching</div>
			<div class="text-xs text-[var(--color-text-secondary)]">
				Adds a rule running them with the submission's settings, and one running nothing else.
			</div>
		</div>
		<ListInput
			label="Only run files matching"
			values={onlyMatching}
			placeholder="*.exe"
			commas
			onchange={(v) => (onlyMatching = v)}
		/>
		<button
			type="button"
			onclick={addOnlyMatching}
			disabled={onlyMatching.length === 0}
			class="h-9 rounded-lg border border-[var(--color-border)] px-3 text-sm text-[var(--color-text-primary)] transition-colors hover:bg-[var(--color-bg-card)] disabled:opacity-50"
		>
			Add
		</button>
	</div>
{/if}

{#each rules as rule, i (i)}
	{@const analysed = analysesMatches(rule)}
	<section
		aria-label="Artifact rule {i + 1}"
		class="my-3 space-y-3 rounded-xl border border-[var(--color-border)] p-3"
	>
		<div class="flex items-center gap-1">
			<h5 class="flex-1 text-sm font-semibold text-[var(--color-text-primary)]">Rule {i + 1}</h5>
			<button
				type="button"
				aria-label="Move rule {i + 1} up"
				class={ICON_BUTTON}
				disabled={i === 0}
				onclick={() => move(i, -1)}><ArrowUpIcon class="size-4" /></button
			>
			<button
				type="button"
				aria-label="Move rule {i + 1} down"
				class={ICON_BUTTON}
				disabled={i === rules.length - 1}
				onclick={() => move(i, 1)}><ArrowDownIcon class="size-4" /></button
			>
			<button
				type="button"
				aria-label="Remove rule {i + 1}"
				class={ICON_BUTTON}
				onclick={() => onchange(rules.toSpliced(i, 1))}><Trash2Icon class="size-4" /></button
			>
		</div>

		<div>
			<div class="{LABEL} mb-1">Relation</div>
			<div class="flex flex-wrap gap-1" role="group" aria-label="Relation of rule {i + 1}">
				{#each RULE_RELATIONS as relation (relation)}
					<button
						type="button"
						aria-pressed={rule.relation.includes(relation)}
						onclick={() => toggleRelation(i, relation)}
						class="h-7 rounded-md border px-2.5 text-xs transition-colors
							{rule.relation.includes(relation)
							? 'border-[var(--color-accent)] bg-[var(--color-tab-active)] text-[var(--color-text-primary)]'
							: 'border-[var(--color-border)] text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)]'}"
					>
						{relation}
					</button>
				{/each}
			</div>
		</div>

		<div class="grid grid-cols-1 gap-x-4 gap-y-2 md:grid-cols-[auto_1fr] md:items-center">
			<span class={LABEL}>Name</span>
			<ListInput
				label="Name patterns of rule {i + 1}"
				values={rule.name}
				placeholder="*.exe"
				commas
				onchange={(name) => update(i, { name })}
			/>
			<span class={LABEL}>Emitted by</span>
			<ListInput
				label="Source plugins of rule {i + 1}"
				values={rule.source}
				placeholder="Plugin name"
				commas
				onchange={(source) => update(i, { source })}
			/>
			<span class={LABEL}>Type</span>
			<input
				type="text"
				aria-label="Type regex of rule {i + 1}"
				placeholder="executable/windows/.*"
				value={rule.type}
				oninput={(e) => update(i, { type: e.currentTarget.value })}
				class={INPUT}
			/>
			<span class={LABEL}>Depth at most</span>
			<input
				type="number"
				min="1"
				step="1"
				aria-label="Maximum depth of rule {i + 1}"
				placeholder="Any"
				value={rule.maxDepth ?? ''}
				onchange={(e) => update(i, { maxDepth: numberOrNull(e) })}
				class={INPUT}
			/>
			<span class={LABEL}>Size at most (bytes)</span>
			<input
				type="number"
				min="0"
				step="1"
				aria-label="Maximum size of rule {i + 1}"
				placeholder="Any"
				value={rule.maxSize ?? ''}
				onchange={(e) => update(i, { maxSize: numberOrNull(e) })}
				class={INPUT}
			/>
			<span class={LABEL}>Plugin's choice</span>
			<SelectMenu
				label="Plugin's choice of rule {i + 1}"
				choices={REQUESTED}
				value={rule.requested === null ? '' : String(rule.requested)}
				dim={rule.requested === null}
				class="w-full md:w-75"
				onchange={(v) => update(i, { requested: v === '' ? null : v === 'true' })}
			/>
		</div>

		<div class="flex items-center gap-2 max-md:flex-wrap">
			<span class="{LABEL} flex-1">Then</span>
			<div
				role="radiogroup"
				aria-label="Action of rule {i + 1}"
				class="flex gap-0.5 rounded-lg border border-[var(--color-border)] bg-[var(--color-bg-tertiary)] p-0.5 max-md:w-full"
			>
				{#each ACTIONS as a (a.value)}
					<button
						type="button"
						role="radio"
						aria-checked={rule.action === a.value}
						onclick={() => update(i, { action: a.value })}
						class="h-7.5 rounded-md px-3 text-sm whitespace-nowrap transition-colors max-md:h-10 max-md:flex-1 max-md:px-1
							{rule.action === a.value
							? 'bg-[var(--color-tab-active)] text-[var(--color-text-primary)]'
							: 'text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)]'}"
					>
						{a.label}
					</button>
				{/each}
			</div>
		</div>

		{#if analysed}
			<div class="grid grid-cols-1 gap-x-4 gap-y-2 md:grid-cols-[auto_1fr] md:items-center">
				{#if runs}
					<span class={LABEL}>Run it</span>
					<SelectMenu
						label="Detonation of rule {i + 1}"
						choices={DETONATE}
						value={rule.detonate}
						dim={rule.detonate === 'auto'}
						class="w-full md:w-75"
						onchange={(v) => update(i, { detonate: v as ChildDetonate })}
					/>
				{/if}
				<span class={LABEL}>Only these plugins</span>
				<ListInput
					label="Plugins of rule {i + 1}"
					values={rule.plugins ?? []}
					placeholder="Task's plugins"
					commas
					accepts={known}
					onchange={(v) => update(i, { plugins: v.length > 0 ? v : null })}
				/>
				<span class={LABEL}>Skip plugins</span>
				<ListInput
					label="Excluded plugins of rule {i + 1}"
					values={rule.excludedPlugins}
					placeholder="Plugin name"
					commas
					accepts={known}
					onchange={(excludedPlugins) => update(i, { excludedPlugins })}
				/>
			</div>
		{/if}
	</section>
{/each}

<button
	type="button"
	onclick={() => onchange([...rules, emptyRule()])}
	class="mt-1 flex h-9 items-center gap-1.5 rounded-lg border border-[var(--color-border)] px-3 text-sm text-[var(--color-text-primary)] transition-colors hover:bg-[var(--color-bg-card)]"
>
	<PlusIcon class="size-4" />
	Add rule
</button>
