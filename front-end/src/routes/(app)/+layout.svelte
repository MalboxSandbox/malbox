<script lang="ts">
	import AppLayout from '#lib/layouts/AppLayout.svelte';
	import ContextMenu from '#lib/components/context-menu/ContextMenu.svelte';
	import ValuePreview from '#lib/components/ValuePreview.svelte';
	import { transformStore } from '#lib/stores/transforms.svelte.ts';
	import { toasts } from '#lib/stores/toasts.svelte.ts';
	import { subscribeEvents } from '#lib/api/events.ts';
	import { kindLabel } from '#lib/indicators/kinds.ts';
	import type { IndicatorLiveEvent } from '#lib/api/types.ts';

	let { children }: { children?: import('svelte').Snippet } = $props();

	$effect(() => {
		transformStore.loadCustomTransforms(fetch);
	});

	// A verdict change reaches one event per task the indicator appears in:
	// toast each indicator at most once a minute.
	const INDICATOR_TOAST_GAP_MS = 60_000;
	// eslint-disable-next-line svelte/prefer-svelte-reactivity -- bookkeeping, never rendered
	const lastIndicatorToast = new Map<number, number>();

	function onIndicator(e: IndicatorLiveEvent) {
		const now = Date.now();
		const last = lastIndicatorToast.get(e.indicator_id);
		if (last !== undefined && now - last < INDICATOR_TOAST_GAP_MS) return;
		lastIndicatorToast.set(e.indicator_id, now);
		toasts.push(
			{
				kind: 'warning',
				message: `${kindLabel(e.indicator_kind)} ${e.value} is now ${e.to}; it appears in earlier tasks.`
			},
			10000
		);
	}

	$effect(() => subscribeEvents({}, { indicator: onIndicator }));
</script>

<AppLayout>
	{@render children?.()}
</AppLayout>

<ContextMenu />
<ValuePreview />
