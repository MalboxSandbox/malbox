<script lang="ts">
	import type { TaskTreeFeed } from '#lib/artifacts/feed.svelte.ts';
	import { JOB_ERROR_LABEL, JOB_STATE_LABEL, jobSummary, taskJobViews } from '#lib/jobs/view.ts';
	import { formatDuration, truncateMiddle } from '#lib/api/format.ts';

	/**
	 * The run's jobs, as a small header chip that opens a list. Jobs are a
	 * detail of how the analysis ran, so they stay out of the report itself.
	 */
	interface Props {
		feed: TaskTreeFeed;
		open?: boolean;
	}
	let { feed, open = $bindable(false) }: Props = $props();

	const jobs = $derived(feed.tree ? taskJobViews(feed.tree) : []);
	const summary = $derived(jobSummary(jobs));
	const jobsLabel = $derived(`${jobs.length} ${jobs.length === 1 ? 'job' : 'jobs'}`);
	const summaryText = $derived.by(() => {
		const parts: string[] = [];
		if (summary.failed) parts.push(`${summary.failed} failed`);
		if (summary.running) parts.push(`${summary.running} running`);
		if (summary.waiting) parts.push(`${summary.waiting} waiting`);
		if (summary.finished) parts.push(`${summary.finished} finished`);
		return parts.join(' · ');
	});

	let root: HTMLElement | undefined = $state();

	$effect(() => {
		if (!open) return;
		const onDown = (e: MouseEvent) => {
			if (root && !root.contains(e.target as Node)) open = false;
		};
		const onKey = (e: KeyboardEvent) => {
			if (e.key === 'Escape') open = false;
		};
		document.addEventListener('mousedown', onDown);
		document.addEventListener('keydown', onKey);
		return () => {
			document.removeEventListener('mousedown', onDown);
			document.removeEventListener('keydown', onKey);
		};
	});
</script>

{#if jobs.length > 0}
	<span class="relative inline-flex" bind:this={root}>
		<button
			type="button"
			aria-expanded={open}
			aria-label="{jobsLabel}, {summaryText}"
			onclick={() => (open = !open)}
			class="inline-flex h-8 items-center gap-1.5 rounded-lg border border-[var(--color-border)] px-3 text-[13px] font-medium text-[var(--color-text-secondary)] transition-colors hover:bg-[var(--color-bg-tertiary)] hover:text-[var(--color-text-primary)]"
		>
			{#if summary.failed > 0}
				<svg
					viewBox="0 0 24 24"
					fill="none"
					stroke="#f87171"
					stroke-width="2"
					stroke-linecap="round"
					class="size-3.5"
					aria-hidden="true"
					><circle cx="12" cy="12" r="10" /><path d="M12 8v4" /><path d="M12 16h.01" /></svg
				>
			{:else if summary.running + summary.waiting > 0}
				<svg
					viewBox="0 0 24 24"
					fill="none"
					stroke="#0ea5e9"
					stroke-width="2"
					stroke-linecap="round"
					class="size-3.5 animate-spin"
					aria-hidden="true"><path d="M21 12a9 9 0 1 1-6.219-8.56" /></svg
				>
			{/if}
			{jobsLabel}
		</button>

		{#if open}
			<div
				role="dialog"
				aria-label="Jobs"
				class="absolute right-0 top-[calc(100%+8px)] z-30 flex w-[540px] max-w-[calc(100vw-48px)] flex-col gap-3 rounded-xl border border-[var(--color-border)] bg-[var(--color-bg-secondary)] p-4 shadow-lg shadow-black/25"
			>
				<div class="flex items-center gap-2.5 pl-3">
					<span class="text-sm font-semibold text-[var(--color-text-primary)]">Jobs</span>
					<span class="text-xs text-[var(--color-text-secondary)]">{summaryText}</span>
					<button
						type="button"
						aria-label="Close jobs"
						onclick={() => (open = false)}
						class="ml-auto flex size-7 items-center justify-center rounded-md text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)]"
					>
						<svg
							viewBox="0 0 24 24"
							fill="none"
							stroke="currentColor"
							stroke-width="2"
							stroke-linecap="round"
							class="size-3.5"
							aria-hidden="true"><path d="M18 6 6 18" /><path d="m6 6 12 12" /></svg
						>
					</button>
				</div>
				<div class="h-px bg-[var(--color-border)]/60" aria-hidden="true"></div>
				<ul class="flex max-h-[460px] flex-col gap-0.5 overflow-y-auto">
					{#each jobs as j (j.id)}
						{@const dur = j.durationMs !== null ? formatDuration(j.durationMs) : null}
						<li
							class="grid grid-cols-[160px_minmax(0,1fr)_96px_56px] items-center gap-x-4 rounded-lg px-3 py-2"
						>
							<span class="truncate text-[13px] font-medium text-[var(--color-text-primary)]"
								>{j.analyzer}</span
							>
							<span class="truncate text-xs text-[var(--color-text-secondary)]" title={j.target}
								>{truncateMiddle(j.target)}</span
							>
							{#if j.state === 'failed'}
								<span
									class="group relative inline-flex cursor-help items-center gap-1 text-xs font-medium text-red-400"
									title="{j.errorClass ? JOB_ERROR_LABEL[j.errorClass] : 'Error'}{j.error
										? `: ${j.error}`
										: ''}"
								>
									Failed
									<svg
										viewBox="0 0 24 24"
										fill="none"
										stroke="currentColor"
										stroke-width="2"
										stroke-linecap="round"
										class="size-3"
										aria-hidden="true"
										><circle cx="12" cy="12" r="10" /><path d="M12 16v-4" /><path
											d="M12 8h.01"
										/></svg
									>
								</span>
							{:else}
								<span
									class="text-xs {j.state === 'running'
										? 'font-medium text-sky-200'
										: 'text-[var(--color-text-secondary)]'}">{JOB_STATE_LABEL[j.state]}</span
								>
							{/if}
							<span class="text-right text-xs tabular-nums text-[var(--color-text-secondary)]"
								>{dur ?? '—'}</span
							>
						</li>
					{/each}
				</ul>
			</div>
		{/if}
	</span>
{/if}
