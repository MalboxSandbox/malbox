<script lang="ts">
	import type { TaskSummary } from '#lib/api/types.ts';

	interface Props {
		tasks: TaskSummary[];
		activeRunId: string;
		latestTaskId: string | null;
		onselect: (id: string) => void;
	}

	let { tasks, activeRunId, latestTaskId, onselect }: Props = $props();
	let open = $state(false);

	const isLatest = $derived(latestTaskId !== null && activeRunId === latestTaskId);
	const isCombined = $derived(activeRunId === 'combined');
	const activeTask = $derived(tasks.find((t) => String(t.id) === activeRunId));

	// The trigger names the run in words ("Latest", "Run of Nov 27"); its
	// number and platform are in the tooltip.
	const triggerLabel = $derived.by(() => {
		if (isCombined) return 'All runs';
		if (isLatest || !activeTask) return activeTask ? 'Latest' : `Run #${activeRunId}`;
		const day = new Date(activeTask.created_on).toLocaleDateString(undefined, {
			month: 'short',
			day: 'numeric'
		});
		return `Run of ${day}`;
	});
	const triggerTitle = $derived.by(() => {
		if (!activeTask) return undefined;
		const state =
			activeTask.status === 'failed'
				? ', failed'
				: activeTask.status === 'running' || activeTask.status === 'pending'
					? ', in progress'
					: activeTask.status === 'canceled'
						? ', canceled'
						: '';
		return `Run #${activeTask.id}, ${platformName(activeTask.platform)}${state}`;
	});

	function platformName(platform: string): string {
		if (platform === 'windows') return 'Windows';
		if (platform === 'linux') return 'Linux';
		if (!platform) return 'No platform';
		return platform.charAt(0).toUpperCase() + platform.slice(1);
	}

	function timeAgo(dateStr: string): string {
		const seconds = Math.floor((Date.now() - new Date(dateStr).getTime()) / 1000);
		if (seconds < 60) return 'just now';
		const minutes = Math.floor(seconds / 60);
		if (minutes < 60) return `${minutes}m ago`;
		const hours = Math.floor(minutes / 60);
		if (hours < 24) return `${hours}h ago`;
		const days = Math.floor(hours / 24);
		if (days < 7) return `${days}d ago`;
		const weeks = Math.floor(days / 7);
		if (weeks < 5) return `${weeks}w ago`;
		const months = Math.floor(days / 30);
		return `${months}mo ago`;
	}

	function runLabel(task: TaskSummary, latest: boolean): string {
		if (latest) return 'Latest';
		return new Date(task.created_on).toLocaleString(undefined, {
			month: 'short',
			day: 'numeric',
			hour: '2-digit',
			minute: '2-digit'
		});
	}

	// Status in words, coloured like the jobs list: red for failures,
	// blue while running, grey otherwise.
	const STATUS: Record<string, { label: string; cls: string }> = {
		running: { label: 'Running', cls: 'font-medium text-sky-200' },
		pending: { label: 'Queued', cls: 'text-[var(--color-text-secondary)]' },
		failed: { label: 'Failed', cls: 'font-medium text-red-400' },
		canceled: { label: 'Canceled', cls: 'text-[var(--color-text-secondary)]' },
		completed: { label: 'Completed', cls: 'text-[var(--color-text-secondary)]' }
	};

	const failedCount = $derived(tasks.filter((t) => t.status === 'failed').length);
	const summaryText = $derived(
		`${tasks.length} ${tasks.length === 1 ? 'run' : 'runs'}${failedCount ? ` · ${failedCount} failed` : ''}`
	);

	function choose(id: string) {
		onselect(id);
		open = false;
	}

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

<div class="relative inline-flex items-center" bind:this={root}>
	<button
		type="button"
		aria-haspopup="menu"
		aria-expanded={open}
		title={triggerTitle}
		class="inline-flex h-8 items-center gap-1 rounded-lg border border-[var(--color-border)] pl-3 pr-2 text-[13px] font-medium text-[var(--color-text-secondary)] transition-colors hover:bg-[var(--color-bg-tertiary)] hover:text-[var(--color-text-primary)]"
		onclick={() => (open = !open)}
	>
		{#if activeTask?.status === 'failed'}
			<svg
				viewBox="0 0 24 24"
				fill="none"
				stroke="#f87171"
				stroke-width="2"
				stroke-linecap="round"
				class="mr-0.5 size-3.5"
				aria-label="Run failed"
				role="img"><circle cx="12" cy="12" r="10" /><path d="M12 8v4" /><path d="M12 16h.01" /></svg
			>
		{:else if activeTask?.status === 'running' || activeTask?.status === 'pending'}
			<svg
				viewBox="0 0 24 24"
				fill="none"
				stroke="#0ea5e9"
				stroke-width="2"
				stroke-linecap="round"
				class="mr-0.5 size-3.5 animate-spin"
				aria-label="Analysis in progress"
				role="img"><path d="M21 12a9 9 0 1 1-6.219-8.56" /></svg
			>
		{:else if activeTask?.status === 'canceled'}
			<svg
				viewBox="0 0 24 24"
				fill="none"
				stroke="currentColor"
				stroke-width="2"
				stroke-linecap="round"
				class="mr-0.5 size-3.5"
				aria-label="Run canceled"
				role="img"><circle cx="12" cy="12" r="10" /><path d="m4.9 4.9 14.2 14.2" /></svg
			>
		{/if}
		{triggerLabel}
		<svg
			class="size-3.5 transition-transform {open ? 'rotate-180' : ''}"
			viewBox="0 0 20 20"
			fill="currentColor"
			aria-hidden="true"
		>
			<path
				fill-rule="evenodd"
				d="M5.22 8.22a.75.75 0 0 1 1.06 0L10 11.94l3.72-3.72a.75.75 0 1 1 1.06 1.06l-4.25 4.25a.75.75 0 0 1-1.06 0L5.22 9.28a.75.75 0 0 1 0-1.06Z"
				clip-rule="evenodd"
			/>
		</svg>
	</button>

	{#if open}
		<div
			role="dialog"
			aria-label="Runs"
			class="absolute right-0 top-[calc(100%+8px)] z-30 flex w-[440px] max-w-[calc(100vw-48px)] flex-col gap-3 rounded-xl border border-[var(--color-border)] bg-[var(--color-bg-secondary)] p-4 shadow-lg shadow-black/25"
		>
			<div class="flex items-center gap-2.5 pl-3">
				<span class="text-sm font-semibold text-[var(--color-text-primary)]">Runs</span>
				<span class="text-xs text-[var(--color-text-secondary)]">{summaryText}</span>
				<button
					type="button"
					aria-label="Close runs"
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
			<ul class="flex max-h-[360px] flex-col gap-0.5 overflow-y-auto">
				{#each tasks as task (task.id)}
					{@const id = String(task.id)}
					{@const status = STATUS[task.status] ?? STATUS.completed}
					{@const active = activeRunId === id}
					<li>
						<button
							type="button"
							aria-current={active ? 'true' : undefined}
							title="Run #{task.id}"
							onclick={() => choose(id)}
							class="grid w-full grid-cols-[136px_minmax(0,1fr)_76px_56px] items-center gap-x-4 rounded-lg px-3 py-2 text-left transition-colors
								{active ? 'bg-[var(--color-bg-card)]' : 'hover:bg-[var(--color-bg-tertiary)]'}"
						>
							<span
								class="whitespace-nowrap text-[13px] font-medium text-[var(--color-text-primary)]"
								>{runLabel(task, latestTaskId !== null && id === latestTaskId)}</span
							>
							<span class="truncate text-xs text-[var(--color-text-secondary)]"
								>{platformName(task.platform)}</span
							>
							<span class="whitespace-nowrap text-xs {status.cls}">{status.label}</span>
							<span
								class="whitespace-nowrap text-right text-xs tabular-nums text-[var(--color-text-secondary)]"
								>{task.created_on ? timeAgo(task.created_on) : '—'}</span
							>
						</button>
					</li>
				{/each}
			</ul>
			<div class="h-px bg-[var(--color-border)]/60" aria-hidden="true"></div>
			<button
				type="button"
				aria-current={isCombined ? 'true' : undefined}
				onclick={() => choose('combined')}
				class="flex w-full items-center rounded-lg px-3 py-2 text-left text-[13px] font-medium transition-colors
					{isCombined
					? 'bg-[var(--color-bg-card)] text-[var(--color-text-primary)]'
					: 'text-[var(--color-text-secondary)] hover:bg-[var(--color-bg-tertiary)] hover:text-[var(--color-text-primary)]'}"
			>
				All runs combined
			</button>
		</div>
	{/if}
</div>
