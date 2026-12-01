<script lang="ts">
	import { invalidate } from '$app/navigation';
	import { refreshOnEvents } from '#lib/api/events.ts';
	import type { Snippet } from 'svelte';
	import type { LayoutData } from './$types';

	interface Props {
		data: LayoutData;
		children: Snippet;
	}
	let { data, children }: Props = $props();

	// A status change of any of the sample's tasks (started, finished, reopened
	// by a rescan) reloads the overview and, through `parent()`, the page.
	$effect(() =>
		refreshOnEvents({}, () => invalidate('malbox:sample'), {
			filter: (e) => 'task_id' in e && data.overview.tasks.some((t) => t.id === e.task_id)
		})
	);
</script>

<div class="mx-auto max-w-7xl">
	{@render children()}
</div>
