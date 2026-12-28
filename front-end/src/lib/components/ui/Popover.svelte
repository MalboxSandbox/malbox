<script lang="ts">
	import type { Snippet } from 'svelte';

	/**
	 * A floating panel under the control it belongs to. Render it, while open,
	 * inside a `relative` element that also holds that control: a press outside
	 * of that element, or Escape, closes it. Lines up with the control's right
	 * edge, or with its left one where that would run out of the page.
	 * `beside` opens it to the right of the control instead, bottom edges
	 * lined up, as for a control at the foot of the sidebar.
	 */
	interface Props {
		label: string;
		onclose: () => void;
		/** Width of the panel, as a class. */
		width?: string;
		place?: 'below' | 'beside';
		children: Snippet;
	}
	let { label, onclose, width = 'w-[264px]', place = 'below', children }: Props = $props();

	let panel: HTMLElement | undefined = $state();
	let fromLeft = $state(false);

	$effect(() => {
		const root = panel?.parentElement;
		if (!panel || !root) return;
		const edge = panel.closest('main')?.getBoundingClientRect().left ?? 0;
		fromLeft = root.getBoundingClientRect().right - panel.offsetWidth < edge;

		const onDown = (e: MouseEvent) => {
			if (!root.contains(e.target as Node)) onclose();
		};
		const onKey = (e: KeyboardEvent) => {
			if (e.key !== 'Escape') return;
			onclose();
			root.querySelector<HTMLElement>('[aria-expanded]')?.focus();
		};
		document.addEventListener('mousedown', onDown);
		document.addEventListener('keydown', onKey);
		return () => {
			document.removeEventListener('mousedown', onDown);
			document.removeEventListener('keydown', onKey);
		};
	});
</script>

<div
	bind:this={panel}
	role="dialog"
	aria-label={label}
	class="absolute z-30 max-w-[calc(100vw-32px)] rounded-xl border border-[var(--color-border)] bg-[var(--color-bg-secondary)] p-1.5 text-[13px] text-[var(--color-text-primary)] shadow-lg shadow-black/25 {width} {place ===
	'beside'
		? 'bottom-0 left-[calc(100%+8px)]'
		: `top-[calc(100%+8px)] ${fromLeft ? 'left-0' : 'right-0'}`}"
>
	{@render children()}
</div>
