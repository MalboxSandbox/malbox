<script lang="ts">
	import { CheckIcon } from '@lucide/svelte';
	import type { Choice } from '#lib/submission/options.ts';

	interface Props {
		label: string;
		choices: Choice[];
		values: string[];
		/** Shown when there is nothing to choose from. */
		empty?: string;
		onchange: (values: string[]) => void;
	}

	let { label, choices, values, empty = '', onchange }: Props = $props();

	/** Picked values the list does not have stay visible, so they can be taken out. */
	const rows = $derived<Choice[]>([
		...values
			.filter((v) => !choices.some((c) => c.value === v))
			.map((v) => ({ value: v, label: v })),
		...choices
	]);

	const toggle = (value: string) =>
		onchange(values.includes(value) ? values.filter((v) => v !== value) : [...values, value]);
</script>

<div role="group" aria-label={label} data-first class="list max-h-60 overflow-y-auto">
	{#each rows as c (c.value)}
		<button
			type="button"
			role="checkbox"
			aria-checked={values.includes(c.value)}
			onclick={() => toggle(c.value)}
			class="flex min-h-8 w-full items-center justify-between gap-4 rounded-md px-2.5 text-left transition-colors hover:bg-[var(--color-bg-card)] focus-visible:bg-[var(--color-bg-card)] focus-visible:outline-none max-md:min-h-11"
		>
			<span class="min-w-0 truncate" title={c.label}>{c.label}</span>
			{#if values.includes(c.value)}<CheckIcon class="size-3.5 shrink-0" />{/if}
		</button>
	{:else}
		<p class="px-2.5 py-2 text-xs text-[var(--color-text-secondary)]">{empty}</p>
	{/each}
</div>

<style>
	.list {
		scrollbar-width: thin;
		scrollbar-color: var(--color-border) transparent;
	}
</style>
