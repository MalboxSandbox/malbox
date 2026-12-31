<script lang="ts" module>
	/** What the open menu shows. */
	export type RunMenuView = 'runs' | 'jobs' | 'logs' | 'visibility';
</script>

<script lang="ts">
	import {
		BanIcon,
		CheckIcon,
		ChevronDownIcon,
		ChevronLeftIcon,
		ChevronRightIcon,
		CircleAlertIcon,
		LoaderCircleIcon,
		LockIcon,
		TriangleAlertIcon,
		UsersIcon
	} from '@lucide/svelte';
	import type {
		ArtifactLink,
		JobLog,
		Task,
		TaskSummary,
		TaskTree,
		TaskVisibility
	} from '#lib/api/types.ts';
	import { formatBytes, formatDuration } from '#lib/api/format.ts';
	import { listJobLogs } from '#lib/api/tasks.ts';
	import { auth } from '#lib/stores/auth.svelte.ts';
	import {
		JOB_STATE_LABEL,
		jobSubject,
		jobSummary,
		taskJobViews,
		type JobView
	} from '#lib/jobs/view.ts';
	import {
		RUN_ALERT_LABEL,
		runAlert,
		runDate,
		shownRuns,
		timeAgo,
		type RunAlert
	} from '#lib/report/runs.ts';
	import IncompleteBadge from '#lib/components/ui/IncompleteBadge.svelte';
	import Popover from '#lib/components/ui/Popover.svelte';
	import ArtifactPreview from './ArtifactPreview.svelte';

	/**
	 * Everything about the shown run behind one button: which run it is, its
	 * jobs, who can see it, and the sample's other runs. The button carries one
	 * icon, who can see the run or, when it needs attention, its state; it is
	 * filled while a run other than the newest one is open.
	 */
	interface Props {
		/** The sample's runs, newest first. */
		runs: TaskSummary[];
		/** A run's id, or `combined`. */
		activeId: string;
		/** The shown run; null in the combined view or when it failed to load. */
		run: Task | null;
		/** The shown run's tree, for its jobs. */
		tree: TaskTree | null;
		pluginName: (name: string) => string;
		canSetVisibility: boolean;
		busy?: boolean;
		canceling?: boolean;
		/** The open view; null while closed. */
		view?: RunMenuView | null;
		/** The job the jobs view points out. */
		job?: number | null;
		onselect: (id: string) => void;
		onvisibility: (visibility: TaskVisibility) => void;
		oncancel: () => void;
	}
	let {
		runs,
		activeId,
		run,
		tree,
		pluginName,
		canSetVisibility,
		busy = false,
		canceling = false,
		view = $bindable(null),
		job = null,
		onselect,
		onvisibility,
		oncancel
	}: Props = $props();

	let button: HTMLButtonElement | undefined = $state();
	let unfolded = $state(false);
	/** The view the menu came back from, whose row gets the focus. */
	let leftView = $state<RunMenuView | null>(null);
	/** The job whose logs the logs view lists. */
	let logJob = $state<JobView | null>(null);
	let logs = $state<JobLog[] | null>(null);
	let logsError = $state<string | null>(null);
	/** The log open in the preview. */
	let preview = $state<ArtifactLink | null>(null);

	const active = $derived(runs.find((r) => String(r.id) === activeId) ?? null);
	const newestId = $derived(runs.length > 0 ? String(runs[0].id) : null);
	const isNewest = $derived(activeId === newestId);
	const listed = $derived(unfolded ? runs : shownRuns(runs, activeId));
	// The run list is loaded once; the shown run itself stays current.
	const alertOf = (r: TaskSummary): RunAlert => runAlert(run?.id === r.id ? run.status : r.status);
	const alert = $derived(run ? runAlert(run.status) : active ? runAlert(active.status) : null);

	const label = $derived(
		!active ? 'All runs' : isNewest ? 'Latest run' : runDate(active.created_on)
	);

	const jobs = $derived(run && tree?.task_id === run.id ? taskJobViews(tree) : []);
	const summary = $derived(jobSummary(jobs));
	const jobsText = $derived.by(() => {
		if (summary.failed) return `${summary.failed} failed`;
		if (summary.running) return `${summary.running} running`;
		if (summary.waiting) return `${summary.waiting} waiting`;
		return `${summary.finished} finished`;
	});

	const VISIBILITY = [
		{ id: 'private', label: 'Private', note: 'Only its owner', icon: LockIcon },
		{ id: 'instance', label: 'Instance', note: 'Everyone on this instance', icon: UsersIcon }
	] as const;
	const visibility = $derived(VISIBILITY.find((v) => v.id === run?.visibility) ?? null);
	const someFailed = $derived(alert === null && summary.failed > 0);
	/** What the button's icon says. */
	const status = $derived(
		alert ? RUN_ALERT_LABEL[alert] : someFailed ? `Jobs: ${jobsText}` : (visibility?.label ?? null)
	);

	function toggle() {
		unfolded = false;
		leftView = null;
		view = view ? null : 'runs';
	}
	function show(next: RunMenuView) {
		leftView = view;
		view = next;
	}
	function openLogs(j: JobView) {
		logJob = j;
		logs = null;
		logsError = null;
		show('logs');
		listJobLogs(fetch, run!.id, j.id)
			.then((l) => {
				if (logJob?.id === j.id) logs = l;
			})
			.catch((e) => {
				if (logJob?.id === j.id) logsError = e instanceof Error ? e.message : 'Failed to load logs';
			});
	}
	function choose(id: string) {
		view = null;
		button?.focus();
		if (id !== activeId) onselect(id);
	}
	/** Brings the pointed out job into view. */
	const pointed = (when: boolean) => (node: HTMLElement) => {
		if (when) node.scrollIntoView({ block: 'nearest' });
	};
	/** Moves the focus along when the row that had it is replaced. */
	const focused = (when: boolean) => (node: HTMLElement) => {
		if (when) node.focus({ preventScroll: true });
	};

	const FOCUS = 'focus-visible:outline-2 focus-visible:outline-[var(--color-accent)]';
	const ROW = `flex h-8 w-full items-center gap-2 whitespace-nowrap rounded-lg px-2 text-left transition-colors ${FOCUS}`;
	const IDLE = 'hover:bg-[var(--color-bg-tertiary)]';
	const ON = 'bg-[var(--color-bg-card)]';
	const ASIDE =
		'ml-auto flex shrink-0 items-center gap-2 text-xs text-[var(--color-text-secondary)]';
</script>

{#snippet alertIcon(kind: RunAlert)}
	{#if kind === 'failed'}
		<CircleAlertIcon class="size-3.5 shrink-0 text-red-400" aria-hidden="true" />
	{:else if kind === 'running'}
		<LoaderCircleIcon
			class="size-3.5 shrink-0 animate-spin text-sky-500 motion-reduce:animate-none"
			aria-hidden="true"
		/>
	{:else if kind === 'canceled'}
		<BanIcon class="size-3.5 shrink-0 text-[var(--color-text-secondary)]" aria-hidden="true" />
	{/if}
{/snippet}

{#snippet back(title: string, to: RunMenuView = 'runs')}
	<button
		type="button"
		aria-label="Back to {to}"
		onclick={() => show(to)}
		class="flex h-8 w-full items-center gap-1.5 rounded-lg pl-1 pr-2 font-semibold transition-colors {IDLE} {FOCUS}"
		{@attach focused(true)}
	>
		<ChevronLeftIcon
			class="size-4 shrink-0 text-[var(--color-text-secondary)]"
			aria-hidden="true"
		/>
		{title}
	</button>
{/snippet}

<div class="relative inline-flex">
	<button
		bind:this={button}
		type="button"
		aria-haspopup="dialog"
		aria-expanded={view !== null}
		aria-label="Run: {label}{status ? `, ${status.toLowerCase()}` : ''}"
		title={status ?? undefined}
		onclick={toggle}
		class="inline-flex h-8 items-center gap-2 whitespace-nowrap rounded-lg border border-[var(--color-border)] pl-3 pr-2 text-[13px] font-medium text-[var(--color-text-primary)] transition-colors hover:bg-[var(--color-bg-tertiary)] {FOCUS} {view
			? 'bg-[var(--color-bg-tertiary)]'
			: ''}"
	>
		{#if alert}
			{@render alertIcon(alert)}
		{:else if someFailed}
			<TriangleAlertIcon class="size-3.5 shrink-0 text-amber-400" aria-hidden="true" />
		{:else if visibility}
			<visibility.icon
				class="size-3.5 shrink-0 text-[var(--color-text-secondary)]"
				aria-hidden="true"
			/>
		{/if}
		{label}
		<ChevronDownIcon
			class="size-3.5 shrink-0 text-[var(--color-text-secondary)]"
			aria-hidden="true"
		/>
	</button>

	{#if view}
		<Popover label="Run" onclose={() => (view = null)}>
			{#if view === 'runs'}
				<ul class="max-h-64 overflow-y-auto">
					{#each listed as r (r.id)}
						{@const id = String(r.id)}
						{@const mark = alertOf(r)}
						<li>
							<button
								type="button"
								aria-current={id === activeId ? 'true' : undefined}
								title="Run #{r.id}{mark ? `, ${RUN_ALERT_LABEL[mark].toLowerCase()}` : ''}"
								onclick={() => choose(id)}
								class="{ROW} {id === activeId ? ON : IDLE}"
							>
								{id === newestId ? 'Latest run' : runDate(r.created_on)}
								<span class={ASIDE}>
									{@render alertIcon(mark)}
									{#if mark}<span class="sr-only">{RUN_ALERT_LABEL[mark]}</span>{/if}
									{#if run?.id === r.id ? run.partial : r.partial}<IncompleteBadge />{/if}
									{timeAgo(r.created_on)}
								</span>
							</button>
						</li>
					{/each}
				</ul>
				{#if listed.length < runs.length}
					<button
						type="button"
						onclick={() => (unfolded = true)}
						class="{ROW} {IDLE} text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)]"
						>{runs.length - listed.length} more {runs.length - listed.length === 1
							? 'run'
							: 'runs'}</button
					>
				{/if}
				<button
					type="button"
					aria-current={active ? undefined : 'true'}
					onclick={() => choose('combined')}
					class="{ROW} {active ? IDLE : ON}">All runs combined</button
				>
				{#if run}
					<div class="mx-2 my-1.5 h-px bg-[var(--color-border)]/60" aria-hidden="true"></div>
					{#if jobs.length > 0}
						<button
							type="button"
							onclick={() => show('jobs')}
							class="{ROW} {IDLE}"
							{@attach focused(leftView === 'jobs')}
						>
							Jobs
							<span class={ASIDE}>
								{#if summary.failed > 0}{@render alertIcon('failed')}{/if}
								{jobsText}
								<ChevronRightIcon class="size-3.5" aria-hidden="true" />
							</span>
						</button>
					{/if}
					{#if canSetVisibility}
						<button
							type="button"
							onclick={() => show('visibility')}
							class="{ROW} {IDLE}"
							{@attach focused(leftView === 'visibility')}
						>
							Visibility
							<span class={ASIDE}>
								{visibility?.label}
								<ChevronRightIcon class="size-3.5" aria-hidden="true" />
							</span>
						</button>
					{:else if visibility}
						<div class={ROW}>
							Visibility
							<span class={ASIDE}>{visibility.label}</span>
						</div>
					{/if}
					{#if alert === 'running'}
						<button
							type="button"
							disabled={canceling}
							onclick={oncancel}
							class="{ROW} {IDLE} disabled:opacity-50"
							>{canceling ? 'Canceling…' : 'Cancel run'}</button
						>
					{/if}
				{/if}
			{:else if view === 'jobs'}
				{@render back('Jobs')}
				<ul class="max-h-80 overflow-y-auto">
					{#each jobs as j (j.id)}
						{@const name = j.kind === 'detonation' ? 'Detonation' : pluginName(j.analyzer)}
						{@const subject = tree ? jobSubject(j, tree, pluginName) : null}
						{@const time = j.durationMs !== null ? formatDuration(j.durationMs) : null}
						<li
							class="rounded-lg px-2 {j.id === job ? ON : ''}"
							title={j.note ?? subject ?? undefined}
							{@attach pointed(j.id === job)}
						>
							<div class="flex h-8 items-center gap-2">
								<span class="max-w-[60%] shrink-0 truncate">{name}</span>
								{#if subject}
									<span class="min-w-0 truncate text-xs text-[var(--color-text-secondary)]"
										>{subject}</span
									>
								{/if}
								<span class={ASIDE}>
									{#if j.logCount > 0 && auth.can('log:read')}
										<button
											type="button"
											aria-label="Logs of {name}"
											title="{j.logCount} logs"
											onclick={() => openLogs(j)}
											class="rounded px-1 text-xs underline-offset-2 hover:underline {FOCUS}"
											>Logs</button
										>
									{/if}
									{#if j.state === 'failed'}
										{@render alertIcon('failed')}
									{:else if j.state === 'running'}
										{@render alertIcon('running')}
									{/if}
									{j.state === 'completed' && time ? time : JOB_STATE_LABEL[j.state]}
								</span>
							</div>
							{#if j.note}
								<p
									class="-mt-1 line-clamp-2 break-words pb-1.5 text-xs text-[var(--color-text-secondary)]"
								>
									{j.note}
								</p>
							{/if}
						</li>
					{/each}
				</ul>
			{:else if view === 'logs'}
				{@render back(
					`Logs · ${logJob?.kind === 'detonation' ? 'Detonation' : pluginName(logJob?.analyzer ?? '')}`,
					'jobs'
				)}
				{#if logsError}
					<div class="{ROW} text-red-400">{logsError}</div>
				{:else if logs === null}
					<div class="{ROW} text-[var(--color-text-secondary)]">Loading…</div>
				{:else if logs.length === 0}
					<div class="{ROW} text-[var(--color-text-secondary)]">No logs</div>
				{:else}
					<ul class="max-h-80 overflow-y-auto">
						{#each logs as l (l.id)}
							<li>
								<button
									type="button"
									title="{pluginName(l.plugin)}, attempt {l.attempt}"
									onclick={() => {
										preview = {
											result_name: l.name,
											format: l.format,
											size_bytes: l.size_bytes,
											url: l.content_url,
											artifact_id: l.id,
											analyze: false
										};
										view = null;
									}}
									class="{ROW} {IDLE}"
								>
									<span class="min-w-0 truncate">{l.name}</span>
									<span class={ASIDE}
										>{formatBytes(l.size_bytes)}{l.truncated ? ' · truncated' : ''}</span
									>
								</button>
							</li>
						{/each}
					</ul>
				{/if}
			{:else}
				{@render back('Visibility')}
				{#each VISIBILITY as v (v.id)}
					{@const on = visibility?.id === v.id}
					<button
						type="button"
						aria-pressed={on}
						disabled={busy}
						onclick={() => {
							if (!on) onvisibility(v.id);
						}}
						class="flex w-full items-center gap-2.5 rounded-lg px-2 py-1.5 text-left transition-colors {IDLE} {FOCUS}"
					>
						<v.icon class="size-4 shrink-0 text-[var(--color-text-secondary)]" aria-hidden="true" />
						<span class="min-w-0 flex-1">
							{v.label}
							<span class="block text-xs text-[var(--color-text-secondary)]">{v.note}</span>
						</span>
						{#if on}
							<CheckIcon
								class="size-4 shrink-0 text-[var(--color-text-secondary)]"
								aria-hidden="true"
							/>
						{/if}
					</button>
				{/each}
			{/if}
		</Popover>
	{/if}
</div>

<ArtifactPreview artifact={preview} onclose={() => (preview = null)} />
