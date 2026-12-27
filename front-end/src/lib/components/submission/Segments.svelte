<script lang="ts">
	import type { Choice } from '#lib/submission/options.ts';

	interface Props {
		label: string;
		choices: Choice[];
		value: string;
		onchange: (value: string) => void;
		class?: string;
	}

	let { label, choices, value, onchange, class: className = '' }: Props = $props();
</script>

<div
	role="radiogroup"
	aria-label={label}
	class="flex gap-0.5 rounded-lg border border-[var(--color-border)] bg-[var(--color-bg-tertiary)] p-0.5 max-md:w-full {className}"
>
	{#each choices as c (c.value)}
		<button
			type="button"
			role="radio"
			aria-checked={value === c.value}
			onclick={() => onchange(c.value)}
			class="h-7.5 flex-1 rounded-md px-3 text-sm whitespace-nowrap transition-colors max-md:h-10 max-md:px-1
				{value === c.value
				? 'bg-[var(--color-tab-active)] text-[var(--color-text-primary)]'
				: 'text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)]'}"
		>
			{c.label}
		</button>
	{/each}
</div>
