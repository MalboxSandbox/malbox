<script lang="ts">
	import { ChevronDownIcon } from '@lucide/svelte';
	import type { ArtifactAction, ChildDetonate } from '#lib/api/types.ts';
	import { analysesMatches, emptyRule, type ArtifactRuleConfig } from '#lib/submission/config.ts';
	import type { Choice } from '#lib/submission/options.ts';
	import Checklist from './Checklist.svelte';
	import FieldPopover from './FieldPopover.svelte';
	import Segments from './Segments.svelte';
	import SelectMenu from './SelectMenu.svelte';
	import { RULE_TOKEN } from './ruleToken.ts';

	/** What happens to the files of a rule. */
	interface Props {
		effect: Pick<ArtifactRuleConfig, 'action' | 'detonate'> &
			Partial<Pick<ArtifactRuleConfig, 'plugins' | 'excludedPlugins'>>;
		/** Names the rule for assistive technology. */
		of: string;
		/** Whether the sample may run; running its files is not offered otherwise. */
		runs: boolean;
		/** Plugins to choose from; left out where they cannot be chosen. */
		plugins?: string[];
		open?: boolean;
		onopenchange?: (open: boolean) => void;
		onchange: (patch: Partial<ArtifactRuleConfig>) => void;
	}

	let {
		effect,
		of,
		runs,
		plugins,
		open = false,
		onopenchange = () => {},
		onchange
	}: Props = $props();

	const ACTIONS: Choice[] = [
		{ value: 'analyze', label: 'Analyze', description: 'As a sample of its own' },
		{ value: 'store', label: 'Store', description: 'Kept, and can be analyzed later' },
		{ value: 'discard', label: 'Discard', description: 'Only its name is kept' },
		{ value: 'plugin', label: 'Plugin decides', description: 'Analyzed if its plugin asked for it' }
	];
	const DETONATE: Choice[] = [
		{
			value: 'auto',
			label: 'Run automatically',
			description: 'If a profile matches and its parent did not run'
		},
		{
			value: 'profile',
			label: 'Run if a profile matches',
			description: 'Even if its parent ran'
		},
		{
			value: 'submission',
			label: 'Run with these settings',
			description: 'In place of the file you submit'
		},
		{ value: 'never', label: 'Never run', description: 'Nor the files found in it' }
	];
	const MODES: Choice[] = [
		{ value: 'all', label: 'All' },
		{ value: 'only', label: 'Only' },
		{ value: 'except', label: 'All except' }
	];

	const analysed = $derived(analysesMatches({ ...emptyRule(), ...effect }));

	// ---- plugins ----
	const only = $derived(effect.plugins ?? null);
	const except = $derived(effect.excludedPlugins ?? []);
	const mode = $derived(only !== null ? 'only' : except.length > 0 ? 'except' : 'all');
	/** Picked before any plugin is, which the rule itself cannot tell. */
	let pickedMode = $state<string | null>(null);
	const shownMode = $derived(pickedMode ?? mode);
	const picked = $derived(only ?? except);
	const pluginText = $derived(
		[
			only !== null ? `Only ${only.join(', ') || 'no plugin'}` : '',
			except.length > 0 ? `All except ${except.join(', ')}` : ''
		]
			.filter(Boolean)
			.join(', ') || 'All plugins'
	);

	function setPlugins(mode: string, names: string[]) {
		onchange({
			plugins: mode === 'only' && names.length > 0 ? names : null,
			excludedPlugins: mode === 'except' ? names : []
		});
	}
</script>

<SelectMenu
	compact
	label="What happens to {of}"
	choices={ACTIONS}
	value={effect.action}
	onchange={(v) => onchange({ action: v as ArtifactAction })}
/>
{#if analysed && runs}
	<SelectMenu
		compact
		label="Whether to run {of}"
		choices={DETONATE}
		value={effect.detonate}
		onchange={(v) => onchange({ detonate: v as ChildDetonate })}
	/>
{/if}
{#if analysed && plugins}
	<FieldPopover
		label="Plugins of {of}"
		{open}
		onopenchange={(next) => {
			pickedMode = null;
			onopenchange(next);
		}}
		triggerClass="{RULE_TOKEN} max-w-full md:max-w-60"
	>
		{#snippet trigger()}
			<span class="truncate" title={pluginText}>{pluginText}</span>
			<ChevronDownIcon class="size-3.5 shrink-0 text-[var(--color-text-secondary)]" />
		{/snippet}
		<div class="p-1">
			<div class="p-1.5">
				<Segments
					label="Which plugins"
					choices={MODES}
					value={shownMode}
					onchange={(next) => {
						pickedMode = next;
						setPlugins(next, picked);
					}}
				/>
			</div>
			{#if shownMode !== 'all'}
				<Checklist
					label="Plugins"
					choices={plugins.map((p) => ({ value: p, label: p }))}
					values={picked}
					empty="No plugins installed"
					onchange={(names) => {
						pickedMode = shownMode;
						setPlugins(shownMode, names);
					}}
				/>
			{/if}
		</div>
	</FieldPopover>
{/if}
