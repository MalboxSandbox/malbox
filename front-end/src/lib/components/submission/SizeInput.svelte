<script lang="ts">
	import { untrack } from 'svelte';
	import { SIZE_UNITS, sizeParts, type SizeUnit } from '#lib/submission/rules.ts';
	import Segments from './Segments.svelte';

	interface Props {
		label: string;
		/** Bytes; null for no limit. */
		value: number | null;
		onchange: (value: number | null) => void;
	}

	let { label, value, onchange }: Props = $props();

	// The number stays as typed; the unit does not jump when the size passes 1 MB.
	const start = untrack(() => (value === null ? null : sizeParts(value)));
	let amount = $state<number | null>(start?.amount ?? null);
	let unit = $state<SizeUnit>(start?.unit ?? 'MB');

	function send() {
		onchange(amount !== null && amount >= 0 ? Math.round(amount * SIZE_UNITS[unit]) : null);
	}
</script>

<div class="flex gap-2">
	<input
		type="number"
		min="0"
		step="any"
		aria-label={label}
		bind:value={amount}
		oninput={send}
		class="h-9 min-w-0 flex-1 [appearance:textfield] [&::-webkit-inner-spin-button]:appearance-none rounded-lg border border-[var(--color-border)] bg-[var(--color-bg-tertiary)] px-3 text-sm text-[var(--color-text-primary)] focus:border-[var(--color-accent)] focus:outline-none focus:ring-1 focus:ring-[var(--color-accent)] max-md:h-11"
	/>
	<Segments
		label="Unit"
		choices={[
			{ value: 'KB', label: 'KB' },
			{ value: 'MB', label: 'MB' }
		]}
		value={unit}
		class="w-28!"
		onchange={(u) => {
			unit = u as SizeUnit;
			send();
		}}
	/>
</div>
