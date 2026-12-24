<script lang="ts">
	import { XIcon } from '@lucide/svelte';
	import { defaultConfig, type SubmissionConfig } from '#lib/submission/config.ts';
	import { changes } from '#lib/submission/options.ts';

	interface Props {
		config: SubmissionConfig;
		/** Options the caller already shows; they still count for Reset. */
		hide?: string[];
		/** Options left out altogether. */
		ignore?: string[];
		onchange: (config: SubmissionConfig) => void;
		/** Opens the options, from "N more". */
		onmore: () => void;
	}

	let { config, hide = [], ignore = [], onchange, onmore }: Props = $props();

	const MAX = 6;
	const all = $derived(changes(config).filter((c) => !ignore.includes(c.id)));
	const chips = $derived(all.filter((c) => !hide.includes(c.id)));

	const LINK =
		'rounded px-1 py-0.5 text-xs font-medium text-[var(--color-text-secondary)] transition-colors hover:text-[var(--color-text-primary)]';
</script>

{#if all.length > 0}
	<div class="flex max-w-3xl flex-wrap items-center justify-center gap-2">
		{#each chips.slice(0, MAX) as chip (chip.id)}
			<span
				class="inline-flex h-6.5 max-w-full items-center gap-1 rounded-md bg-[var(--color-bg-card)] pr-1 pl-2 text-xs font-medium text-[var(--color-text-primary)]"
			>
				<span class="truncate" title={chip.text}>{chip.text}</span>
				<button
					type="button"
					aria-label="Reset {chip.text}"
					onclick={() => onchange(chip.reset(config))}
					class="flex size-4.5 shrink-0 items-center justify-center rounded text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)]"
				>
					<XIcon class="size-3" />
				</button>
			</span>
		{/each}
		{#if chips.length > MAX}
			<button type="button" onclick={onmore} class={LINK}>{chips.length - MAX} more</button>
		{/if}
		<button type="button" onclick={() => onchange(defaultConfig())} class={LINK}>Reset</button>
	</div>
{/if}
