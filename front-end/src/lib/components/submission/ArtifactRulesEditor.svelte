<script lang="ts">
	import { tick } from 'svelte';
	import { GripVerticalIcon, PlusIcon, Trash2Icon } from '@lucide/svelte';
	import {
		inertRules,
		matchesEverything,
		type ArtifactRuleConfig,
		type SubmissionConfig
	} from '#lib/submission/config.ts';
	import {
		CONDITIONS,
		RULE_STARTS,
		hasCondition,
		moveRule,
		ruleCounts,
		withRuleStart,
		type Condition,
		type FoundFile,
		type RuleStart
	} from '#lib/submission/rules.ts';
	import FieldPopover from './FieldPopover.svelte';
	import RuleCondition from './RuleCondition.svelte';
	import RuleEffect from './RuleEffect.svelte';

	/** The rules for extracted files, as `if … then …, otherwise …`. */
	interface Props {
		config: SubmissionConfig;
		/** Whether the sample may detonate; detonation choices are hidden otherwise. */
		runs: boolean;
		/** Plugin names to choose from. */
		plugins: string[];
		/** What an earlier run found: each rule then says how many of its files it matches. */
		run?: { id: number; files: FoundFile[] };
		onchange: (config: SubmissionConfig) => void;
	}

	let { config, runs, plugins, run, onchange }: Props = $props();

	const rules = $derived(config.artifactRules);
	const inert = $derived(inertRules(config));
	const counts = $derived(run && rules.length > 0 ? ruleCounts(rules, run.files) : null);
	const starts = $derived(RULE_STARTS.filter((s) => runs || !s.runs));

	/** The open panel: `<rule>:<condition>`, `<rule>:add`, `<rule>:plugins` or `add`. */
	let opened = $state<string | null>(null);
	const panel = (key: string) => ({
		open: opened === key,
		// A panel that opened in place of this one stays open.
		onopenchange: (open: boolean) => {
			if (open) opened = key;
			else if (opened === key) opened = null;
		}
	});

	const setRules = (artifactRules: ArtifactRuleConfig[]) => onchange({ ...config, artifactRules });

	function update(i: number, patch: Partial<ArtifactRuleConfig>) {
		setRules(rules.map((r, j) => (j === i ? { ...r, ...patch } : r)));
	}

	/** A condition just added has no value yet; it shows while its panel is open. */
	const conditionsOf = (rule: ArtifactRuleConfig, i: number) =>
		CONDITIONS.filter((c) => hasCondition(rule, c.id) || opened === `${i}:${c.id}`);

	function addCondition(i: number, condition: Condition) {
		update(i, condition.start);
		opened = `${i}:${condition.id}`;
	}

	function begin(start: RuleStart) {
		const i = rules.length;
		onchange(withRuleStart(config, start));
		opened = `${i}:${start.first ?? 'add'}`;
	}

	function remove(i: number) {
		opened = null;
		setRules(rules.toSpliced(i, 1));
	}

	// ---- reordering ----
	let list: HTMLElement | undefined = $state();
	let dragging = $state<number | null>(null);

	const rowOf = (i: number) => list?.querySelector(`[data-rule="${i}"]`)?.getBoundingClientRect();

	function startDrag(e: PointerEvent & { currentTarget: HTMLElement }, i: number) {
		if (e.button !== 0) return;
		e.currentTarget.setPointerCapture(e.pointerId);
		opened = null;
		dragging = i;
	}

	function drag(e: PointerEvent) {
		if (dragging === null) return;
		const middle = (box: DOMRect) => box.top + box.height / 2;
		const above = rowOf(dragging - 1);
		const below = rowOf(dragging + 1);
		const to =
			below && e.clientY > middle(below)
				? dragging + 1
				: above && e.clientY < middle(above)
					? dragging - 1
					: null;
		if (to === null) return;
		setRules(moveRule(rules, dragging, to));
		dragging = to;
	}

	async function moveByKey(e: KeyboardEvent, i: number) {
		if (e.key !== 'ArrowUp' && e.key !== 'ArrowDown') return;
		e.preventDefault();
		const to = i + (e.key === 'ArrowUp' ? -1 : 1);
		if (to < 0 || to >= rules.length) return;
		setRules(moveRule(rules, i, to));
		await tick();
		list?.querySelector<HTMLElement>(`[data-rule="${to}"] [data-grip]`)?.focus();
	}

	const files = (n: number | null) => (n === null ? '' : n === 1 ? '1 file' : `${n} files`);

	const FOCUS = 'focus-visible:outline-2 focus-visible:outline-[var(--color-accent)]';
	const ICON_BUTTON =
		'flex h-8 w-7 shrink-0 items-center justify-center rounded-md text-[var(--color-text-secondary)] transition-colors hover:bg-[var(--color-bg-card)] hover:text-[var(--color-text-primary)] max-md:size-11';
	const MENU_ITEM = `flex w-full items-center justify-between gap-4 rounded-md px-2.5 text-left transition-colors hover:bg-[var(--color-bg-card)] focus-visible:bg-[var(--color-bg-card)] focus-visible:outline-none`;
	// On a phone the buttons of a line go under its first word.
	const ROW =
		'grid grid-cols-[4.25rem_minmax(0,1fr)_auto] gap-x-2 gap-y-1.5 py-2.5 max-md:grid-cols-[minmax(0,1fr)_auto]';
	const WORD = 'text-sm leading-8 text-[var(--color-text-secondary)] max-md:leading-11';
	const LINE = 'flex min-w-0 flex-wrap items-center gap-1.5 max-md:col-span-2 max-md:col-start-1';
	const COUNT = 'text-xs font-medium whitespace-nowrap text-[var(--color-text-secondary)]';
</script>

<h4
	class="mt-3 flex justify-between gap-4 text-xs font-medium text-[var(--color-text-secondary)] md:pr-16"
>
	Rules
	{#if counts && run}<span class="max-md:pr-24">In run #{run.id}</span>{/if}
</h4>

<div
	bind:this={list}
	class="divide-y divide-[var(--color-border)]/60 border-b border-[var(--color-border)]/60"
>
	{#each rules as rule, i (i)}
		{@const of = `rule ${i + 1}`}
		{@const unused = CONDITIONS.filter((c) => !hasCondition(rule, c.id))}
		<section
			aria-label="Rule {i + 1}"
			data-rule={i}
			class="{ROW} {dragging === i ? 'rounded-lg bg-[var(--color-bg-card)]' : ''}"
		>
			<span class={WORD}>{i === 0 ? 'If' : 'Else if'}</span>
			<div class="{LINE} max-md:row-start-2">
				{#each conditionsOf(rule, i) as condition (condition.id)}
					<RuleCondition
						{condition}
						{rule}
						{of}
						{plugins}
						{...panel(`${i}:${condition.id}`)}
						onchange={(patch) => update(i, patch)}
					/>
				{:else}
					<span class="text-sm text-[var(--color-text-secondary)]"
						>No condition yet, so this rule is left out</span
					>
				{/each}
				{#if unused.length > 0}
					<FieldPopover
						icon
						label="Add a condition to {of}"
						triggerClass={ICON_BUTTON}
						width="w-70"
						{...panel(`${i}:add`)}
					>
						{#snippet trigger()}<PlusIcon class="size-4" />{/snippet}
						<div data-first class="p-1">
							{#each unused as condition (condition.id)}
								<button
									type="button"
									onclick={() => addCondition(i, condition)}
									class="{MENU_ITEM} min-h-8 max-md:min-h-11"
								>
									{condition.label}
									<span class="text-xs whitespace-nowrap text-[var(--color-text-secondary)]">
										{condition.example}
									</span>
								</button>
							{/each}
						</div>
					</FieldPopover>
				{/if}
			</div>
			<div class="flex items-center self-start max-md:col-start-2 max-md:row-start-1">
				{#if counts && !matchesEverything(rule)}
					<span class="{COUNT} mr-2">{files(counts.rules[i])}</span>
				{/if}
				<button
					type="button"
					data-grip
					aria-label="Move rule {i + 1}"
					title="Drag, or use the arrow keys, to reorder"
					onpointerdown={(e) => startDrag(e, i)}
					onpointermove={drag}
					onpointerup={() => (dragging = null)}
					onpointercancel={() => (dragging = null)}
					onkeydown={(e) => moveByKey(e, i)}
					class="{ICON_BUTTON} {FOCUS} cursor-grab touch-none active:cursor-grabbing"
				>
					<GripVerticalIcon class="size-3.5" />
				</button>
				<button
					type="button"
					aria-label="Remove rule {i + 1}"
					title="Remove"
					onclick={() => remove(i)}
					class="{ICON_BUTTON} {FOCUS}"
				>
					<Trash2Icon class="size-3.5" />
				</button>
			</div>
			<span class="{WORD} max-md:row-start-3">then</span>
			<div class="{LINE} md:col-span-2 max-md:row-start-4">
				<RuleEffect
					effect={rule}
					{of}
					{runs}
					{plugins}
					{...panel(`${i}:plugins`)}
					onchange={(patch) => update(i, patch)}
				/>
			</div>
			{#if inert.has(i)}
				<p class="text-xs text-amber-300 md:col-span-2 md:col-start-2 max-md:col-span-2">
					Changes nothing: files without a rule are treated the same.
				</p>
			{/if}
		</section>
	{/each}

	<section aria-label="All other files" class={ROW}>
		<span class={WORD}>{rules.length > 0 ? 'Otherwise' : 'All files'}</span>
		<div class="{LINE} max-md:row-start-2">
			<RuleEffect
				effect={config.otherFiles}
				of="all other files"
				{runs}
				onchange={({ action, detonate }) =>
					onchange({
						...config,
						otherFiles: {
							action: action ?? config.otherFiles.action,
							detonate: detonate ?? config.otherFiles.detonate
						}
					})}
			/>
		</div>
		{#if counts}
			<span
				class="{COUNT} mr-16 leading-8 max-md:col-start-2 max-md:row-start-1 max-md:mr-24 max-md:leading-11"
			>
				{files(counts.other)}
			</span>
		{/if}
	</section>
</div>

<FieldPopover
	label="Add a rule"
	triggerClass="mt-2 -ml-2 inline-flex h-8 items-center gap-1.5 rounded-lg pr-2.5 pl-2 text-sm font-medium text-[var(--color-text-secondary)] transition-colors hover:bg-[var(--color-bg-card)] hover:text-[var(--color-text-primary)] max-md:h-11"
	width="w-65"
	{...panel('add')}
>
	{#snippet trigger()}
		<PlusIcon class="size-3.5" />
		Add rule
	{/snippet}
	<div data-first class="p-1">
		{#each starts as start (start.id)}
			<button type="button" onclick={() => begin(start)} class="{MENU_ITEM} py-1.5">
				<span>
					{start.label}
					<span class="block text-xs text-[var(--color-text-secondary)]">{start.description}</span>
				</span>
			</button>
		{/each}
	</div>
</FieldPopover>
