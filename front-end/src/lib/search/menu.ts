import { contextMenuStore } from '#lib/stores/contextMenu.svelte.ts';
import { resolveMenuItems } from '#lib/context-menu/registry.ts';
import type { ContextPayload } from '#lib/components/context-menu/types.ts';

/**
 * Opens the app's indicator menu (open its page, search samples, copy, look up
 * externally…) under a "…" button, so pivots work by click as well as by
 * right-click.
 */
export function openIndicatorMenu(anchor: HTMLElement, kind: string, value: string): void {
	const ctx: ContextPayload = { type: 'indicator', value, subtype: kind };
	const items = resolveMenuItems(ctx);
	if (items.length === 0) return;
	const r = anchor.getBoundingClientRect();
	contextMenuStore.openMenu({ x: Math.max(8, r.right - 220), y: r.bottom + 4 }, ctx, items);
}
