<script lang="ts">
	import AggregateSummary from '#lib/components/report/AggregateSummary.svelte';
	import ArtifactTree from '#lib/components/report/ArtifactTree.svelte';
	import { invalidate } from '$app/navigation';
	import { isJobFinished, refreshOnEvents } from '#lib/api/events.ts';
	import { isTerminalStatus } from '#lib/api/format.ts';
	import { isApiError } from '#lib/api/errors.ts';
	import { reportStore } from '#lib/stores/report.svelte.ts';
	import type { PageData } from './$types';

	interface Props {
		data: PageData;
	}
	let { data }: Props = $props();

	let reportError = $state<string | null>(null);

	$effect(() => {
		reportError = null;
		reportStore.set(null);
		data.report.then(
			(r) => reportStore.set(r),
			(err) => {
				reportError = isApiError(err) ? err.message : 'Failed to load report';
			}
		);
		return () => reportStore.set(null);
	});

	// Primitives, so reloads that keep them unchanged do not re-run the effect.
	const taskId = $derived(data.task.id);
	const runOpen = $derived(!isTerminalStatus(data.task.status));

	// While the run is open, its status changes and finished jobs reload the report.
	$effect(() => {
		if (!runOpen) return;
		return refreshOnEvents({ taskId }, () => invalidate('malbox:run-report'), {
			filter: (e) => e.kind === 'task' || isJobFinished(e)
		});
	});
</script>

<div class="space-y-4">
	<div class="flex items-center gap-3">
		<a
			href="/samples/{data.task.sample?.sha256 ?? ''}"
			class="text-sm text-[var(--color-accent)] hover:underline"
		>
			&larr; Back to report
		</a>
		<span class="text-sm text-[var(--color-text-secondary)]">
			Run #{data.taskId}
		</span>
	</div>

	{#if reportError}
		<div class="rounded-lg border-l-2 border-red-500 bg-red-500/10 p-4 text-sm text-red-200">
			{reportError}
		</div>
	{/if}

	<AggregateSummary task={data.task} report={reportStore.current} />

	<div class="space-y-3">
		<h2 class="text-sm font-semibold text-[var(--color-text-primary)]">Artifacts</h2>
		<ArtifactTree taskId={data.task.id} taskStatus={data.task.status} />
	</div>
</div>
