<script lang="ts">
	import type { Snippet } from 'svelte';
	import { Undo2Icon } from '@lucide/svelte';
	import type { SubmissionConfig } from '#lib/submission/config.ts';
	import type { Option } from '#lib/submission/options.ts';
	import ListInput from './ListInput.svelte';
	import SelectMenu from './SelectMenu.svelte';
	import Switch from './Switch.svelte';

	interface Props {
		option: Option;
		config: SubmissionConfig;
		onchange: (config: SubmissionConfig) => void;
		/** Replaces the control. */
		control?: Snippet;
	}

	let { option, config, onchange, control }: Props = $props();

	const value = $derived(option.get(config));
	const changed = $derived(option.changed(config));
	/** Wide controls go under the label on a phone. */
	const wide = $derived(option.control.kind !== 'switch');

	const set = (next: string | number | boolean | string[]) => onchange(option.set(config, next));

	function setNumber(e: Event & { currentTarget: HTMLInputElement }) {
		const next = e.currentTarget.valueAsNumber;
		onchange(Number.isFinite(next) ? option.set(config, Math.round(next)) : option.reset(config));
	}

	const INPUT =
		'h-9 w-full rounded-lg border border-[var(--color-border)] bg-[var(--color-bg-tertiary)] px-3 text-sm text-[var(--color-text-primary)] placeholder:text-[var(--color-text-secondary)] focus:border-[var(--color-accent)] focus:outline-none focus:ring-1 focus:ring-[var(--color-accent)] max-md:h-11 md:w-56';
</script>

<div class="flex min-h-13 items-center gap-2 py-2 {wide ? 'max-md:flex-wrap max-md:py-3' : ''}">
	<div class="min-w-0 flex-1">
		<div class="text-sm text-[var(--color-text-primary)]">{option.label}</div>
		{#if option.description}
			<div class="text-xs text-[var(--color-text-secondary)]">{option.description}</div>
		{/if}
	</div>
	{#if changed}
		<button
			type="button"
			aria-label="Reset {option.label}"
			title="Reset"
			onclick={() => onchange(option.reset(config))}
			class="flex size-7 shrink-0 items-center justify-center rounded-md text-[var(--color-text-secondary)] transition-colors hover:bg-[var(--color-bg-card)] hover:text-[var(--color-text-primary)]"
		>
			<Undo2Icon class="size-3.5" />
		</button>
	{/if}
	<div class="flex justify-end {wide ? 'max-md:w-full' : ''}">
		{#if control}
			{@render control()}
		{:else if option.control.kind === 'segments'}
			<div
				role="radiogroup"
				aria-label={option.label}
				class="flex gap-0.5 rounded-lg border border-[var(--color-border)] bg-[var(--color-bg-tertiary)] p-0.5 max-md:w-full"
			>
				{#each option.control.choices as c (c.value)}
					<button
						type="button"
						role="radio"
						aria-checked={value === c.value}
						onclick={() => set(c.value)}
						class="h-7.5 rounded-md px-3 text-sm whitespace-nowrap transition-colors max-md:h-10 max-md:flex-1 max-md:px-1
							{value === c.value
							? 'bg-[var(--color-tab-active)] text-[var(--color-text-primary)]'
							: 'text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)]'}"
					>
						{c.label}
					</button>
				{/each}
			</div>
		{:else if option.control.kind === 'select'}
			<SelectMenu
				label={option.label}
				choices={option.control.choices}
				value={String(value)}
				dim={!changed}
				onchange={set}
			/>
		{:else if option.control.kind === 'switch'}
			<Switch label={option.label} checked={value === true} onchange={set} />
		{:else if option.control.kind === 'number'}
			<input
				type="number"
				step="1"
				aria-label={option.label}
				value={changed ? value : ''}
				placeholder={option.control.placeholder}
				onchange={setNumber}
				class={INPUT}
			/>
		{:else if option.control.kind === 'text'}
			<input
				type="text"
				aria-label={option.label}
				value={changed ? value : ''}
				placeholder={option.control.placeholder}
				oninput={(e) =>
					onchange(
						e.currentTarget.value ? option.set(config, e.currentTarget.value) : option.reset(config)
					)}
				class={INPUT}
			/>
		{:else}
			<ListInput
				label={option.label}
				values={Array.isArray(value) ? value : []}
				placeholder={option.control.placeholder}
				commas={option.control.commas}
				accepts={option.control.accepts}
				onchange={set}
			/>
		{/if}
	</div>
</div>
