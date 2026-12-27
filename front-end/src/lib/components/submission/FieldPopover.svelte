<script lang="ts">
	import type { Snippet } from 'svelte';
	import { writable } from 'svelte/store';
	import { createPopover } from '@melt-ui/svelte';

	/**
	 * A button with a panel, for use in a modal `<dialog>`: the panel is drawn in
	 * place, as a portal would end up behind the dialog, and is not cut off where
	 * the dialog scrolls.
	 */
	interface Props {
		/** Names the panel, and the button where it has no text of its own. */
		label: string;
		open: boolean;
		onopenchange: (open: boolean) => void;
		trigger: Snippet;
		triggerClass: string;
		/** The button shows only an icon. */
		icon?: boolean;
		width?: string;
		children: Snippet;
	}

	let {
		label,
		open,
		onopenchange,
		trigger: triggerContent,
		triggerClass,
		icon = false,
		width = 'w-75',
		children
	}: Props = $props();

	let panel: HTMLElement | undefined = $state();

	const isOpen = writable(false);
	const {
		elements: { trigger, content }
	} = createPopover({
		open: isOpen,
		portal: null,
		forceVisible: true,
		positioning: { placement: 'bottom-start', strategy: 'fixed', gutter: 4 },
		openFocus: () =>
			panel?.querySelector<HTMLElement>('input, [data-first] button') ?? panel ?? null,
		onOpenChange: ({ curr, next }) => {
			if (next !== curr) onopenchange(next);
			return next;
		}
	});
	$effect(() => isOpen.set(open));
</script>

<button
	use:trigger
	{...$trigger}
	type="button"
	aria-expanded={open}
	aria-label={icon ? label : undefined}
	title={icon ? label : undefined}
	class="focus-visible:outline-2 focus-visible:outline-[var(--color-accent)] {triggerClass}"
>
	{@render triggerContent()}
</button>
{#if open}
	<div
		bind:this={panel}
		use:content
		{...$content}
		role="dialog"
		aria-label={label}
		class="z-10 max-w-[calc(100vw-2rem)] rounded-xl border border-[var(--color-border)] bg-[var(--color-bg-secondary)] text-sm text-[var(--color-text-primary)] shadow-lg shadow-black/25 focus:outline-none {width}"
	>
		{@render children()}
	</div>
{/if}
