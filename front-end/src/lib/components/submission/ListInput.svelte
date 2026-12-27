<script lang="ts">
	import { XIcon } from '@lucide/svelte';

	interface Props {
		label: string;
		values: string[];
		placeholder: string;
		/** Whether a comma ends an entry, as Enter does. */
		commas?: boolean;
		accepts?: (entry: string) => boolean;
		class?: string;
		onchange: (values: string[]) => void;
	}

	let {
		label,
		values,
		placeholder,
		commas = false,
		accepts,
		class: className = 'w-full md:w-75',
		onchange
	}: Props = $props();

	let draft = $state('');
	let invalid = $state(false);

	function add() {
		const entry = draft.trim();
		if (!entry) return;
		if (accepts && !accepts(entry)) {
			invalid = true;
			return;
		}
		if (!commas || !values.includes(entry)) onchange([...values, entry]);
		draft = '';
	}

	function handleKeydown(e: KeyboardEvent) {
		if (e.key === 'Enter' || (commas && e.key === ',')) {
			e.preventDefault();
			add();
		} else if (e.key === 'Backspace' && draft === '' && values.length > 0) {
			onchange(values.slice(0, -1));
		}
	}
</script>

<div
	class="flex min-h-9 flex-wrap items-center gap-1 rounded-lg border bg-[var(--color-bg-tertiary)] p-1 transition-colors focus-within:ring-1 max-md:min-h-11 {className}
		{invalid
		? 'border-[var(--color-error)] focus-within:ring-[var(--color-error)]'
		: 'border-[var(--color-border)] focus-within:border-[var(--color-accent)] focus-within:ring-[var(--color-accent)]'}"
>
	{#each values as value, i (i)}
		<span
			class="inline-flex h-6.5 max-w-full items-center gap-1 rounded-md bg-[var(--color-bg-card)] pl-2 pr-1 text-xs font-medium text-[var(--color-text-primary)]"
		>
			<span class="truncate" title={value}>{value}</span>
			<button
				type="button"
				aria-label="Remove {value}"
				onclick={() => onchange(values.filter((_, j) => j !== i))}
				class="flex size-4.5 shrink-0 items-center justify-center rounded text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)]"
			>
				<XIcon class="size-3" />
			</button>
		</span>
	{/each}
	<!-- Leaving the field keeps what was typed, so Submit never loses it. -->
	<input
		type="text"
		aria-label={label}
		aria-invalid={invalid}
		bind:value={draft}
		oninput={() => (invalid = false)}
		onkeydown={handleKeydown}
		onblur={add}
		placeholder={values.length === 0 ? placeholder : ''}
		class="h-6.5 min-w-16 flex-1 bg-transparent px-2 text-sm text-[var(--color-text-primary)] placeholder:text-[var(--color-text-secondary)] focus:outline-none"
	/>
</div>
