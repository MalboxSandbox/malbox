<script lang="ts">
	import { page } from '$app/state';
	import { goto, invalidate } from '$app/navigation';
	import { tick } from 'svelte';
	import { isJobFinished, refreshOnEvents } from '#lib/api/events.ts';
	import {
		formatBytes,
		formatDuration,
		isTerminalStatus,
		splitDateTime,
		taskStatusLabel,
		truncateMiddle,
		SIDEBAR_NAME_MAX
	} from '#lib/api/format.ts';
	import { cancelTask, getTask, rescanSample } from '#lib/api/tasks.ts';
	import { listPlugins } from '#lib/api/plugins.ts';
	import { isApiError } from '#lib/api/errors.ts';
	import { reportStore, type ReportNavSub, type ReportNavView } from '#lib/stores/report.svelte.ts';
	import { toasts } from '#lib/stores/toasts.svelte.ts';
	import SubmissionConfigModal from '#lib/components/SubmissionConfigModal.svelte';
	import RunTabStrip from '#lib/components/report/RunTabStrip.svelte';
	import ScoreCircle from '#lib/components/report/ScoreCircle.svelte';
	import CopyButton from '#lib/components/ui/CopyButton.svelte';
	import JobsChip from '#lib/components/report/JobsChip.svelte';
	import OverviewTab from '#lib/components/report/tabs/OverviewTab.svelte';
	import AnalysisTab from '#lib/components/report/tabs/AnalysisTab.svelte';
	import ArtifactsTab from '#lib/components/report/tabs/ArtifactsTab.svelte';
	import IndicatorsTab from '#lib/components/report/tabs/IndicatorsTab.svelte';
	import DetailsTab from '#lib/components/report/tabs/DetailsTab.svelte';
	import { TaskTreeFeed } from '#lib/artifacts/feed.svelte.ts';
	import { fileName, taskArtifactViews, type ArtifactView } from '#lib/artifacts/view.ts';
	import { fileIcon, fileTint } from '#lib/report/fileIcons.ts';
	import { REPORT_TABS, TAB_ICONS, parseTab, type ReportTab } from '#lib/report/tabs.ts';
	import {
		aiSummary,
		findBlock,
		findImages,
		findingSources,
		networkHosts,
		pluginLabel,
		pluginStages,
		scoreRows,
		signals,
		stageContent,
		uniqueTtps,
		type Stage
	} from '#lib/report/model.ts';
	import type {
		Classification,
		ChildDetonation,
		Platform,
		PluginType,
		TaskReport
	} from '#lib/api/types.ts';
	import type { PageData } from './$types';

	interface Props {
		data: PageData;
	}

	let { data }: Props = $props();
	const sample = $derived(data.sample);
	const tasks = $derived(data.tasks);

	const sortedTasks = $derived(
		[...tasks].sort((a, b) => new Date(b.created_on).getTime() - new Date(a.created_on).getTime())
	);
	const latestTaskId = $derived.by(() => {
		const completed = sortedTasks.filter((t) => t.status === 'completed');
		return completed.length > 0 ? String(completed[0].id) : null;
	});
	const activeRun = $derived<TaskReport | null>(data.activeRun);
	const aggregate = $derived(data.report.aggregate);

	/** Shows run `id` (`null`: the default run); its report loads on navigation. */
	function selectRun(id: string | null) {
		const url = new URL(page.url.href);
		if (id === null) url.searchParams.delete('run');
		else url.searchParams.set('run', id);
		url.searchParams.delete('art');
		return goto(url, { replace: true, reset: false });
	}

	const isOlderRun = $derived(
		activeRun !== null &&
			latestTaskId !== null &&
			data.activeRunId !== latestTaskId &&
			activeRun.task.status !== 'running'
	);

	// ---- the run and its tree ----
	const runTask = $derived(activeRun?.task ?? null);
	const runOpen = $derived(runTask !== null && !isTerminalStatus(runTask.status));

	// One feed for the run's tree: its files fill the Artifacts tab, its jobs
	// sort plugins into Static and Dynamic and fill the jobs chip.
	const runFeed = new TaskTreeFeed();
	// Primitives, so reloads that keep them unchanged do not refetch.
	const runTaskId = $derived(runTask?.id ?? null);
	const runStatus = $derived(runTask?.status ?? null);
	$effect(() => {
		if (runTaskId === null) return;
		// A status change (finished, or reopened by a rescan) refetches.
		void runStatus;
		runFeed.load(runTaskId);
	});
	$effect(() => {
		if (runTaskId === null || (!runOpen && !runFeed.active)) return;
		return runFeed.watch(runTaskId);
	});

	// ---- the report model ----
	const plugins = $derived(data.plugins);
	// Each installed plugin's type (host or guest) sharpens where its results go.
	let pluginTypes = $state(new Map<string, PluginType>());
	$effect(() => {
		listPlugins(fetch)
			.then((list) => (pluginTypes = new Map(list.map((p) => [p.name, p.plugin_type]))))
			.catch(() => {});
	});
	const stages = $derived(pluginStages(plugins, runFeed.tree, pluginTypes));
	const staticContent = $derived(stageContent(plugins, stages, 'static'));
	const dynamicContent = $derived(stageContent(plugins, stages, 'dynamic'));
	const ai = $derived(aiSummary(plugins));
	const allSignals = $derived(signals(plugins, stages));
	const sources = $derived(findingSources(plugins));
	const ttps = $derived(uniqueTtps(aggregate.ttps));
	const hosts = $derived(networkHosts(aggregate.indicators));
	const processTree = $derived.by(() => {
		const found =
			findBlock(dynamicContent.sections, 'tree') ?? findBlock(staticContent.sections, 'tree');
		return found ? { nodes: found.block.nodes, section: found.section } : null;
	});
	const images = $derived([
		...findImages(dynamicContent.sections),
		...findImages(staticContent.sections)
	]);
	const breakdown = $derived(scoreRows(plugins));
	const labels = $derived(new Map(plugins.map((p) => [p.plugin_name, pluginLabel(p)])));

	const artifactViews = $derived(runFeed.tree ? taskArtifactViews(runFeed.tree) : []);
	const droppedFiles = $derived(artifactViews.filter((v) => v.group === 'file' && v.analyze));

	// ---- the sample ----
	const classification = $derived((aggregate.verdict as Classification | undefined) ?? 'unknown');
	const score = $derived(aggregate.score ?? 0);
	const verdictLabel = $derived(classification.charAt(0).toUpperCase() + classification.slice(1));
	const sampleName = $derived(
		runTask?.target
			? fileName(runTask.target)
			: `${sample.sha256.slice(0, 12)}…${sample.sha256.slice(-6)}`
	);
	const shortType = $derived(sample.file_type.split(',')[0]);
	const tags = $derived(runTask?.tags ?? []);

	// Where the sample was also found: the sample each of those runs analysed.
	let parents = $state<{ taskId: number; name: string; href: string }[]>([]);
	const appearanceIds = $derived(data.appearances.map((a) => a.task_id).join(','));
	$effect(() => {
		const ids = appearanceIds ? [...new Set(appearanceIds.split(',').map(Number))] : [];
		let cancelled = false;
		Promise.all(
			ids.map((id) =>
				getTask(fetch, id)
					.then((t) => ({
						taskId: id,
						name: t.target ? fileName(t.target) : `task #${id}`,
						href: t.sample ? `/samples/${t.sample.sha256}` : `/submissions/${id}`
					}))
					.catch(() => ({ taskId: id, name: `task #${id}`, href: `/submissions/${id}` }))
			)
		).then((list) => {
			if (!cancelled) parents = list;
		});
		return () => {
			cancelled = true;
		};
	});

	// ---- tabs, in the URL so the sidebar and links can name them ----
	const pluginParam = $derived(page.url.searchParams.get('plugin'));
	const tab = $derived.by<ReportTab>(() => {
		const named = page.url.searchParams.get('tab');
		if (!named && pluginParam) return stages.get(pluginParam) ?? 'static';
		return parseTab(named);
	});
	const selectedArtifact = $derived.by<ArtifactView | null>(() => {
		const id = Number(page.url.searchParams.get('art'));
		return tab === 'artifacts' && id ? (artifactViews.find((v) => v.id === id) ?? null) : null;
	});

	function tabHref(id: ReportTab, art: number | null = null): string {
		// eslint-disable-next-line svelte/prefer-svelte-reactivity -- built and read once, never kept
		const params = new URLSearchParams(page.url.search);
		params.delete('plugin');
		params.delete('art');
		if (id === 'overview') params.delete('tab');
		else params.set('tab', id);
		if (art !== null) params.set('art', String(art));
		const qs = params.toString();
		return qs ? `?${qs}` : page.url.pathname;
	}
	const sectionHref = (stage: Stage, anchor: string) => `${tabHref(stage)}#section-${anchor}`;
	const artifactHref = (id: number) => tabHref('artifacts', id);

	// An old plugin link (`?plugin=`) opens that plugin's first section.
	$effect(() => {
		const name = pluginParam;
		if (!name) return;
		const all = [
			...staticContent.sections,
			...dynamicContent.sections,
			...staticContent.failed,
			...dynamicContent.failed
		];
		const target = all.find((s) => s.pluginName === name);
		if (!target) return;
		tick().then(() =>
			document.getElementById(`section-${target.anchor}`)?.scrollIntoView({ block: 'start' })
		);
	});

	// ---- actions ----
	let jobsOpen = $state(false);

	let canceling = $state(false);
	async function handleCancel() {
		if (!runTask || canceling) return;
		canceling = true;
		try {
			await cancelTask(fetch, runTask.id);
			toasts.push({ kind: 'success', message: `Task #${runTask.id} canceled.` });
			await invalidate('malbox:sample');
		} catch (err) {
			const msg = isApiError(err) ? err.message : 'Cancel failed.';
			toasts.push({ kind: 'error', message: msg });
		} finally {
			canceling = false;
		}
	}

	let rescanConfig = $state<{
		timeout: number | null;
		platform: Platform | null;
		tags: string[];
		plugins: string[];
		machineId: number | null;
		snapshotId: string | null;
		priority: number;
		vmMode: 'windows' | 'linux' | 'no-vm';
		deepScan: boolean;
		ignoreCache: boolean;
		detonateChildren: ChildDetonation;
		maxDetonations: number;
	}>({
		timeout: null,
		platform: null,
		tags: [],
		plugins: [],
		machineId: null,
		snapshotId: null,
		priority: 2,
		vmMode: 'windows',
		deepScan: false,
		ignoreCache: false,
		detonateChildren: 'extracted',
		maxDetonations: 3
	});
	let rescanning = $state(false);

	async function handleRescan() {
		if (rescanning) return;
		rescanning = true;
		try {
			const { task_id } = await rescanSample(fetch, sample.id, {
				...(rescanConfig.timeout !== null && { timeout: rescanConfig.timeout }),
				...(rescanConfig.vmMode !== 'no-vm' && { platform: rescanConfig.vmMode }),
				...(rescanConfig.tags.length > 0 && { tags: rescanConfig.tags.join(',') }),
				...(rescanConfig.plugins.length > 0 && { plugins: rescanConfig.plugins.join(',') }),
				...(rescanConfig.snapshotId !== null && { snapshot_id: rescanConfig.snapshotId }),
				machine_id: rescanConfig.machineId ?? undefined,
				params: {
					detonate: rescanConfig.vmMode === 'no-vm' ? 'never' : 'auto',
					detonate_children: rescanConfig.detonateChildren,
					max_detonations: rescanConfig.maxDetonations,
					deep_scan: rescanConfig.deepScan,
					ignore_cache: rescanConfig.ignoreCache
				},
				priority: rescanConfig.priority
			});
			toasts.push({ kind: 'success', message: `Re-analysis task #${task_id} submitted.` });
			await invalidate('malbox:sample');
			await selectRun(String(task_id));
		} catch (err) {
			const msg = isApiError(err) ? err.message : 'Re-analysis failed.';
			toasts.push({ kind: 'error', message: msg });
		} finally {
			rescanning = false;
		}
	}

	// ---- the run's facts, for Details ----
	const runFacts = $derived.by(() => {
		if (!runTask) {
			return [{ label: 'Runs', value: String(tasks.length) }];
		}
		const at = (iso: string | null) => {
			if (!iso) return '—';
			const { date, time } = splitDateTime(iso);
			return `${date} ${time}`;
		};
		const span = (from: string | null, to: string | null) =>
			from && to ? formatDuration(new Date(to).getTime() - new Date(from).getTime()) : null;
		const failed = plugins.filter((p) => p.failed).length;
		const facts = [
			{ label: 'Run', value: `#${runTask.id}` },
			{ label: 'Status', value: taskStatusLabel(runTask.status) },
			{ label: 'Platform', value: runTask.platform === 'linux' ? 'Linux' : 'Windows' },
			...(runTask.machine_id !== null
				? [{ label: 'Machine', value: String(runTask.machine_id) }]
				: []),
			{
				label: 'Plugins',
				value: `${plugins.filter((p) => !p.synthesized).length}${failed ? `, ${failed} failed` : ''}`
			},
			{ label: 'Priority', value: String(runTask.priority) },
			{ label: 'Timeout', value: `${runTask.timeout}s` },
			{ label: 'Submitted', value: at(runTask.created_on) },
			{
				label: 'Started',
				value: runTask.started_on
					? `${at(runTask.started_on)}${span(runTask.created_on, runTask.started_on) ? ` (queued ${span(runTask.created_on, runTask.started_on)})` : ''}`
					: '—'
			},
			{ label: 'Completed', value: at(runTask.completed_on) },
			{ label: 'Duration', value: span(runTask.started_on, runTask.completed_on) ?? '—' }
		];
		return facts;
	});

	// ---- the sidebar: the report's views, the open one's sections ----
	const overviewSubs = $derived.by<ReportNavSub[]>(() => {
		const subs: ReportNavSub[] = [];
		if (ai) subs.push({ id: 'ov-summary', label: 'Summary' });
		if (allSignals.length)
			subs.push({ id: 'signals', label: 'Signals', meta: String(allSignals.length) });
		if (processTree) subs.push({ id: 'ov-tree', label: 'Process tree' });
		if (images.length)
			subs.push({ id: 'ov-shots', label: 'Screenshots', meta: String(images.length) });
		if (ttps.length)
			subs.push({ id: 'ov-attack', label: 'MITRE ATT&CK', meta: String(ttps.length) });
		if (hosts.length)
			subs.push({ id: 'ov-hosts', label: 'Contacted hosts', meta: String(hosts.length) });
		if (droppedFiles.length)
			subs.push({ id: 'ov-files', label: 'Files analysed', meta: String(droppedFiles.length) });
		return subs;
	});
	const stageSubs = (c: typeof staticContent): ReportNavSub[] => [
		...c.sections.map((s) => ({ id: s.anchor, label: s.title })),
		...c.failed.map((f) => ({
			id: f.anchor,
			label: f.label,
			meta: 'Failed',
			tone: 'danger' as const
		}))
	];
	// Files nest under the file they came from, depth first from the sample.
	const artifactSubs = $derived.by<ReportNavSub[]>(() => {
		// eslint-disable-next-line svelte/prefer-svelte-reactivity -- local computation variable
		const byParent = new Map<number | null, ArtifactView[]>();
		const ids = new Set(artifactViews.map((v) => v.id));
		for (const v of artifactViews) {
			const parent = v.parentId !== null && ids.has(v.parentId) ? v.parentId : null;
			const list = byParent.get(parent);
			if (list) list.push(v);
			else byParent.set(parent, [v]);
		}
		const subs: ReportNavSub[] = [];
		const add = (parent: number | null, depth: number) => {
			(byParent.get(parent) ?? []).forEach((v, i) => {
				subs.push({
					id: `art-${v.id}`,
					label: truncateMiddle(v.name, SIDEBAR_NAME_MAX),
					href: artifactHref(v.id),
					icon: fileIcon(v),
					iconTone: fileTint(v.group),
					depth,
					firstChild: i === 0,
					current: selectedArtifact?.id === v.id,
					dimmed: v.state === 'dropped'
				});
				add(v.id, depth + 1);
			});
		};
		add(null, 0);
		return subs;
	});
	const navViews = $derived.by<ReportNavView[]>(() =>
		REPORT_TABS.map((t) => {
			const subs: Record<ReportTab, ReportNavSub[]> = {
				overview: overviewSubs,
				static: stageSubs(staticContent),
				dynamic: stageSubs(dynamicContent),
				artifacts: artifactSubs,
				indicators: [
					{ id: 'ind-iocs', label: 'Indicators', meta: String(aggregate.indicators.length) },
					{ id: 'ind-attack', label: 'MITRE ATT&CK', meta: String(ttps.length) }
				],
				details: [
					{ id: 'det-file', label: 'File' },
					{ id: 'det-run', label: 'This run' },
					...(breakdown.length ? [{ id: 'det-score', label: 'Score breakdown' }] : [])
				]
			};
			const count =
				t.id === 'artifacts' && artifactViews.length
					? String(artifactViews.length)
					: t.id === 'indicators' && aggregate.indicators.length
						? String(aggregate.indicators.length)
						: undefined;
			return {
				id: t.id,
				label: t.short,
				icon: TAB_ICONS[t.id],
				count,
				href: tabHref(t.id),
				active: tab === t.id,
				subs: subs[t.id]
			};
		})
	);

	$effect(() => {
		reportStore.setSamplePage({
			sha256: sample.sha256,
			sample,
			tasks,
			plugins: plugins.filter((p) => !p.failed),
			name: sampleName,
			fileLabel: `${shortType} · ${formatBytes(sample.file_size)}`,
			score,
			classification,
			views: navViews
		});
	});
	$effect(() => () => reportStore.setSamplePage(null));

	// ---- live updates while runs are open ----
	// Ids of unfinished runs, as a string so the effect below only re-runs
	// when the set changes, not on every reload.
	const pendingRunIds = $derived(
		tasks
			.filter((t) => !['completed', 'failed', 'canceled'].includes(t.status))
			.map((t) => t.id)
			.join(',')
	);
	// Each finished job of an unfinished run may add a plugin report.
	$effect(() => {
		const ids = pendingRunIds ? pendingRunIds.split(',').map(Number) : [];
		const stops = ids.map((taskId) =>
			refreshOnEvents({ taskId }, () => invalidate('malbox:sample-report'), {
				filter: isJobFinished
			})
		);
		return () => stops.forEach((stop) => stop());
	});

	const BUTTON =
		'inline-flex h-8 items-center gap-1.5 rounded-lg border border-[var(--color-border)] px-3 text-[13px] font-medium text-[var(--color-text-secondary)] transition-colors hover:bg-[var(--color-bg-tertiary)] hover:text-[var(--color-text-primary)] disabled:cursor-not-allowed disabled:opacity-50';
	const VERDICT_TONE: Record<Classification, string> = {
		malicious: 'text-red-400',
		suspicious: 'text-amber-400',
		clean: 'text-emerald-400',
		unknown: 'text-[var(--color-text-secondary)]'
	};
</script>

<div class="flex flex-col">
	<!-- Breadcrumb -->
	<div class="mb-4 flex items-center gap-1.5 text-[13px] text-[var(--color-text-secondary)]">
		<a href="/submissions" class="transition-colors hover:text-[var(--color-text-primary)]"
			>Submissions</a
		>
		<svg class="size-3.5" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
			<path
				fill-rule="evenodd"
				d="M7.21 14.77a.75.75 0 0 1 .02-1.06L11.168 10 7.23 6.29a.75.75 0 1 1 1.04-1.08l4.5 4.25a.75.75 0 0 1 0 1.08l-4.5 4.25a.75.75 0 0 1-1.06-.02Z"
				clip-rule="evenodd"
			/>
		</svg>
		<span class="truncate text-[var(--color-text-primary)]" title={sampleName}
			>{truncateMiddle(sampleName)}</span
		>
	</div>

	<!-- Sample header: the same for every run -->
	<header class="mb-6 flex flex-wrap items-center gap-5">
		<ScoreCircle {score} {classification} size={64} showLabel={false} />
		<div class="flex min-w-0 flex-[1_1_420px] flex-col gap-1">
			<div class="flex flex-wrap items-baseline gap-x-3 gap-y-1">
				<h1
					class="break-all text-xl font-semibold leading-7 text-[var(--color-text-primary)]"
					title={sampleName}
				>
					{truncateMiddle(sampleName)}
				</h1>
				<span class="text-sm font-semibold {VERDICT_TONE[classification]}">{verdictLabel}</span>
				<span class="text-sm text-[var(--color-text-secondary)]">{score} / 100</span>
			</div>
			<div
				class="flex flex-wrap items-center gap-x-2 gap-y-1 text-[13px] leading-5 text-[var(--color-text-secondary)]"
			>
				<span>{shortType}</span><span aria-hidden="true">·</span>
				<span>{formatBytes(sample.file_size)}</span><span aria-hidden="true">·</span>
				<span class="inline-flex items-center gap-1"
					>SHA256 {sample.sha256.slice(0, 8)}…{sample.sha256.slice(-8)}<CopyButton
						value={sample.sha256}
						size="sm"
					/></span
				>
			</div>
			{#if tags.length > 0 || parents.length > 0}
				<div
					class="mt-1 flex flex-wrap items-center gap-1.5 text-[13px] text-[var(--color-text-secondary)]"
				>
					{#each tags as t (t)}
						<span
							class="inline-flex h-5 items-center rounded-md bg-[var(--color-bg-card)] px-1.5 text-xs font-medium"
							>{t}</span
						>
					{/each}
					{#each parents as p (p.taskId)}
						<a
							href={p.href}
							title="Also found inside {p.name}"
							class="ml-1.5 inline-flex items-center gap-1.5 font-medium text-[var(--color-accent-hover)]"
						>
							<svg
								viewBox="0 0 24 24"
								fill="none"
								stroke="currentColor"
								stroke-width="2"
								stroke-linecap="round"
								stroke-linejoin="round"
								class="size-3.5"
								aria-hidden="true"
								><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71" /><path
									d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"
								/></svg
							>
							{truncateMiddle(p.name)}
						</a>
					{/each}
				</div>
			{/if}
		</div>
		<div class="flex flex-wrap items-center gap-2">
			{#if isOlderRun}
				<button
					type="button"
					class="mr-1 text-[13px] font-medium text-[var(--color-accent-hover)]"
					onclick={() => selectRun(null)}>View latest</button
				>
			{/if}
			<!-- A failed, running or canceled run shows as an icon in the run picker. -->
			<RunTabStrip
				tasks={sortedTasks}
				activeRunId={data.activeRunId}
				{latestTaskId}
				onselect={(id) => selectRun(id)}
			/>
			<JobsChip feed={runFeed} bind:open={jobsOpen} />
			{#if runOpen}
				<button type="button" disabled={canceling} onclick={handleCancel} class={BUTTON}>
					{canceling ? 'Canceling…' : 'Cancel run'}
				</button>
			{/if}
			{#snippet rescanIcon()}
				<svg
					viewBox="0 0 24 24"
					fill="none"
					stroke="currentColor"
					stroke-width="2"
					stroke-linecap="round"
					stroke-linejoin="round"
					class="size-3.5 {rescanning ? 'animate-spin' : ''}"
					aria-hidden="true"
					><path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8" /><path
						d="M21 3v5h-5"
					/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16" /><path
						d="M8 16H3v5"
					/></svg
				>
			{/snippet}
			<SubmissionConfigModal
				config={rescanConfig}
				onApply={(c) => {
					rescanConfig = c;
					handleRescan();
				}}
				triggerLabel={rescanning ? 'Submitting…' : 'Re-analyze'}
				triggerClass={BUTTON}
				triggerIcon={rescanIcon}
			/>
		</div>
	</header>

	<!-- Tabs -->
	<nav
		aria-label="Report"
		class="mb-6 flex flex-wrap gap-1 border-b border-[var(--color-border)]/60 pb-3"
	>
		{#each REPORT_TABS as t (t.id)}
			{@const count = navViews.find((v) => v.id === t.id)?.count}
			<a
				href={tabHref(t.id)}
				aria-current={tab === t.id ? 'page' : undefined}
				class="inline-flex h-8 items-center gap-1.5 rounded-lg px-3 text-[13px] font-medium transition-colors {tab ===
				t.id
					? 'bg-[var(--color-bg-card)] text-[var(--color-text-primary)]'
					: 'text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)]'}"
			>
				{t.label}
				{#if count}<span class="text-xs text-[var(--color-text-secondary)]">{count}</span>{/if}
			</a>
		{/each}
	</nav>

	{#if tab === 'overview'}
		<OverviewTab
			{ai}
			signals={allSignals}
			{processTree}
			{images}
			{ttps}
			ttpSources={sources.ttps}
			{hosts}
			hostSources={sources.indicators}
			{droppedFiles}
			{sectionHref}
			tabHref={(t) => tabHref(t)}
			{artifactHref}
		/>
	{:else if tab === 'static' || tab === 'dynamic'}
		<AnalysisTab
			content={tab === 'static' ? staticContent : dynamicContent}
			emptyText={runOpen
				? 'Analysis in progress. Results appear here as plugins finish.'
				: tab === 'static'
					? 'No static analysis results for this run.'
					: 'This run has no dynamic analysis results. The sample may not have been detonated.'}
			onOpenJobs={() => (jobsOpen = true)}
		/>
	{:else if tab === 'artifacts'}
		<ArtifactsTab
			views={artifactViews}
			selected={selectedArtifact}
			loading={runTaskId !== null && !runFeed.tree && !runFeed.error}
			error={runTaskId === null ? 'Pick a run to see its files.' : runFeed.error}
			{runOpen}
			progress={(id) => runFeed.artifactProgress(id)}
			{artifactHref}
			listHref={tabHref('artifacts')}
			reportHref={(v) => (v.analyze && v.sha256 ? `/samples/${v.sha256}` : null)}
			pluginName={(name) => labels.get(name) ?? name}
			downloadAllHref={null}
		/>
	{:else if tab === 'indicators'}
		<IndicatorsTab
			indicators={aggregate.indicators}
			{ttps}
			indicatorSources={sources.indicators}
			ttpSources={sources.ttps}
		/>
	{:else}
		<DetailsTab {sample} {runFacts} scoreRows={breakdown} score={aggregate.score ?? null} />
	{/if}

	<div class="h-12"></div>
</div>
