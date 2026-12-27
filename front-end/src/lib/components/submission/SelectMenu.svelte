<script lang="ts">
	import { untrack } from 'svelte';
	import { createSelect } from '@melt-ui/svelte';
	import { CheckIcon, ChevronDownIcon } from '@lucide/svelte';
	import type { Choice } from '#lib/submission/options.ts';
	import { RULE_TOKEN } from './ruleToken.ts';

	interface Props {
		label: string;
		choices: Choice[];
		value: string;
		onchange: (value: string) => void;
		/** Dims the text while the value is the default. */
		dim?: boolean;
		disabled?: boolean;
		/** As wide as its text, for use within a line. */
		compact?: boolean;
		/** Shown when no choice has `value`. */
		placeholder?: string;
		class?: string;
	}

	let {
		label,
		choices,
		value,
		onchange,
		dim = false,
		disabled = false,
		compact = false,
		placeholder = '',
		class: className = compact ? 'max-w-full' : 'w-full md:w-56'
	}: Props = $props();

	const {
		elements: { trigger, menu, option },
		states: { open, selected }
	} = createSelect<string>({
		// Rendered in place: a portal would end up behind a modal <dialog>.
		portal: null,
		preventScroll: false,
		forceVisible: true,
		positioning: {
			placement: untrack(() => compact) ? 'bottom-start' : 'bottom-end',
			strategy: 'fixed',
			gutter: 4
		},
		onSelectedChange: ({ curr, next }) => {
			if (next && next.value !== value) onchange(next.value);
			return next ?? curr;
		}
	});

	const current = $derived(choices.find((c) => c.value === value));
	$effect(() => {
		selected.set(current ? { value: current.value, label: current.label } : undefined);
	});

	const groups = $derived.by(() => {
		const byName: { name: string; items: Choice[] }[] = [];
		for (const c of choices) {
			const last = byName.at(-1);
			if (last && last.name === (c.group ?? '')) last.items.push(c);
			else byName.push({ name: c.group ?? '', items: [c] });
		}
		return byName;
	});
</script>

<div class={className}>
	<button
		use:trigger
		{...$trigger}
		type="button"
		{disabled}
		aria-label={label}
		class="focus-visible:outline-2 focus-visible:outline-[var(--color-accent)] disabled:pointer-events-none disabled:opacity-60
			{compact
			? `${RULE_TOKEN} max-w-full`
			: `flex h-9 w-full items-center justify-between gap-2 rounded-lg border border-[var(--color-border)] bg-[var(--color-bg-tertiary)] pl-3 pr-2.5 text-sm transition-colors hover:border-[var(--color-text-secondary)] max-md:h-11 ${dim ? 'text-[var(--color-text-secondary)]' : 'text-[var(--color-text-primary)]'}`}"
	>
		<span class="truncate">{current?.label ?? placeholder}</span>
		<ChevronDownIcon class="size-3.5 shrink-0 text-[var(--color-text-secondary)]" />
	</button>
	{#if $open}
		<div
			use:menu
			{...$menu}
			class="z-10 max-h-72 max-w-80 min-w-56 overflow-y-auto rounded-xl border border-[var(--color-border)] bg-[var(--color-bg-secondary)] p-1 text-sm text-[var(--color-text-primary)] shadow-lg shadow-black/25 focus:outline-none"
		>
			{#each groups as group (group.name)}
				{#if group.name}
					<div class="px-2.5 pt-2 pb-1 text-xs font-medium text-[var(--color-text-secondary)]">
						{group.name}
					</div>
				{/if}
				{#each group.items as c (c.value)}
					<div
						use:option
						{...$option({ value: c.value, label: c.label })}
						class="flex min-h-8 cursor-pointer items-center justify-between gap-4 rounded-md px-2.5 focus:outline-none data-[highlighted]:bg-[var(--color-bg-card)] max-md:min-h-11 {c.description
							? 'py-1.5'
							: ''}"
					>
						<span>
							{c.label}
							{#if c.description}
								<span class="block text-xs text-[var(--color-text-secondary)]">{c.description}</span
								>
							{/if}
						</span>
						{#if c.value === value}<CheckIcon class="size-3.5 shrink-0" />{/if}
					</div>
				{/each}
			{/each}
		</div>
	{/if}
</div>
