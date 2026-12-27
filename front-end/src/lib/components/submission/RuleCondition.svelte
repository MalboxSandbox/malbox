<script lang="ts">
	import { MinusIcon, PlusIcon } from '@lucide/svelte';
	import {
		RULE_RELATIONS,
		type ArtifactRuleConfig,
		type RuleRelation
	} from '#lib/submission/config.ts';
	import {
		FILE_TYPES,
		RELATION_LABELS,
		clearedCondition,
		conditionText,
		type Condition
	} from '#lib/submission/rules.ts';
	import Checklist from './Checklist.svelte';
	import FieldPopover from './FieldPopover.svelte';
	import ListInput from './ListInput.svelte';
	import Segments from './Segments.svelte';
	import SizeInput from './SizeInput.svelte';
	import { RULE_TOKEN } from './ruleToken.ts';

	/** One condition of a rule: its value on a button, which opens to change it. */
	interface Props {
		condition: Condition;
		rule: ArtifactRuleConfig;
		/** Names the rule for assistive technology. */
		of: string;
		plugins: string[];
		open: boolean;
		onopenchange: (open: boolean) => void;
		onchange: (patch: Partial<ArtifactRuleConfig>) => void;
	}

	let { condition, rule, of, plugins, open, onopenchange, onchange }: Props = $props();

	const text = $derived(conditionText(rule, condition.id));
	const name = $derived(`${condition.label} of ${of}`);
	const depth = $derived(rule.maxDepth ?? 1);
	const isList = $derived(['types', 'relation', 'source'].includes(condition.id));

	let pattern = $state('');

	function addPattern() {
		const entry = pattern.trim();
		if (entry && !rule.types.includes(entry)) onchange({ types: [...rule.types, entry] });
		pattern = '';
	}

	function remove() {
		onopenchange(false);
		onchange(clearedCondition(condition.id));
	}

	const STEP =
		'flex size-8.5 items-center justify-center text-[var(--color-text-secondary)] transition-colors hover:text-[var(--color-text-primary)] disabled:opacity-35 max-md:size-11';
</script>

<FieldPopover {open} {onopenchange} label={name} triggerClass="{RULE_TOKEN} max-w-full md:max-w-75">
	{#snippet trigger()}
		<span class="shrink-0 text-[var(--color-text-secondary)]">{condition.label}</span>
		<span class="truncate" title={text}>{text || 'Any'}</span>
	{/snippet}

	<div class={isList ? 'p-1' : 'p-3'}>
		<div
			class="flex items-center justify-between text-xs font-medium text-[var(--color-text-secondary)]
				{isList ? 'py-1.5 pr-1.5 pl-2.5' : 'mb-2'}"
		>
			{condition.label}
			<button
				type="button"
				aria-label="Remove {name}"
				onclick={remove}
				class="rounded px-1 transition-colors hover:text-[var(--color-text-primary)] focus-visible:outline-2 focus-visible:outline-[var(--color-accent)] max-md:py-2"
			>
				Remove
			</button>
		</div>

		{#if condition.id === 'name'}
			<ListInput
				label={name}
				values={rule.name}
				placeholder={condition.example}
				commas
				class="w-full"
				onchange={(next) => onchange({ name: next })}
			/>
		{:else if condition.id === 'types'}
			<Checklist
				label={name}
				choices={FILE_TYPES}
				values={rule.types}
				onchange={(types) => onchange({ types })}
			/>
			<div class="p-1.5">
				<input
					type="text"
					aria-label="Type pattern of {of}"
					placeholder="Or a pattern, like text/.*"
					bind:value={pattern}
					onkeydown={(e) => {
						if (e.key !== 'Enter') return;
						e.preventDefault();
						addPattern();
					}}
					onblur={addPattern}
					class="h-9 w-full rounded-lg border border-[var(--color-border)] bg-[var(--color-bg-tertiary)] px-3 text-sm placeholder:text-[var(--color-text-secondary)] focus:border-[var(--color-accent)] focus:outline-none focus:ring-1 focus:ring-[var(--color-accent)] max-md:h-11"
				/>
			</div>
		{:else if condition.id === 'relation'}
			<Checklist
				label={name}
				choices={RULE_RELATIONS.map((r) => ({ value: r, label: RELATION_LABELS[r] }))}
				values={rule.relation}
				onchange={(relation) => onchange({ relation: relation as RuleRelation[] })}
			/>
		{:else if condition.id === 'source'}
			<Checklist
				label={name}
				choices={plugins.map((p) => ({ value: p, label: p }))}
				values={rule.source}
				empty="No plugins installed"
				onchange={(source) => onchange({ source })}
			/>
		{:else if condition.id === 'maxSize'}
			<SizeInput label={name} value={rule.maxSize} onchange={(maxSize) => onchange({ maxSize })} />
		{:else if condition.id === 'maxDepth'}
			<div
				data-first
				role="group"
				aria-label={name}
				class="flex w-max items-center rounded-lg border border-[var(--color-border)] bg-[var(--color-bg-tertiary)]"
			>
				<button
					type="button"
					aria-label="Fewer levels"
					disabled={depth <= 1}
					onclick={() => onchange({ maxDepth: depth - 1 })}
					class={STEP}><MinusIcon class="size-3.5" /></button
				>
				<span class="min-w-8 text-center" aria-live="polite">{depth}</span>
				<button
					type="button"
					aria-label="More levels"
					onclick={() => onchange({ maxDepth: depth + 1 })}
					class={STEP}><PlusIcon class="size-3.5" /></button
				>
			</div>
		{:else}
			<Segments
				label={name}
				choices={[
					{ value: 'true', label: 'Yes' },
					{ value: 'false', label: 'No' }
				]}
				value={String(rule.requested)}
				onchange={(v) => onchange({ requested: v === 'true' })}
			/>
		{/if}
	</div>
</FieldPopover>
