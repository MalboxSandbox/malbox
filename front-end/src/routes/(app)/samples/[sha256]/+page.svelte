<script lang="ts">
	import { page } from '$app/state';
	import { goto, invalidate } from '$app/navigation';
	import { tick, untrack } from 'svelte';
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
	import {
		cancelTask,
		getPluginReport,
		getTask,
		getTaskIndicators,
		getTaskReport,
		rescanSample,
		setTaskVisibility
	} from '#lib/api/tasks.ts';
	import { auth } from '#lib/stores/auth.svelte.ts';
	import { getSamplePluginReport } from '#lib/api/samples.ts';
	import { listPlugins } from '#lib/api/plugins.ts';
	import { isApiError } from '#lib/api/errors.ts';
	import { reportStore, type ReportNavSub, type ReportNavView } from '#lib/stores/report.svelte.ts';
	import { sidebar } from '#lib/stores/sidebar.svelte.ts';
	import { toasts } from '#lib/stores/toasts.svelte.ts';
	import OptionsDialog from '#lib/components/submission/OptionsDialog.svelte';
	import {
		defaultConfig,
		toSubmissionFields,
		type SubmissionConfig
	} from '#lib/submission/config.ts';
	import { submissionError } from '#lib/submission/errors.ts';
	import RunMenu, { type RunMenuView } from '#lib/components/report/RunMenu.svelte';
	import DetonationNotice from '#lib/components/report/DetonationNotice.svelte';
	import GapBanner, { type GapLinks } from '#lib/components/report/GapBanner.svelte';
	import ScoreCircle from '#lib/components/report/ScoreCircle.svelte';
	import CopyButton from '#lib/components/ui/CopyButton.svelte';
	import OverviewTab from '#lib/components/report/tabs/OverviewTab.svelte';
	import AnalysisTab from '#lib/components/report/tabs/AnalysisTab.svelte';
	import ArtifactsTab from '#lib/components/report/tabs/ArtifactsTab.svelte';
	import IndicatorsTab from '#lib/components/report/tabs/IndicatorsTab.svelte';
	import { sampleGraph } from '#lib/indicators/graph/model.ts';
	import DetailsTab from '#lib/components/report/tabs/DetailsTab.svelte';
	import PluginFilter from '#lib/components/report/PluginFilter.svelte';
	import { TaskTreeFeed } from '#lib/artifacts/feed.svelte.ts';
	import { fileName, taskArtifactViews, type ArtifactView } from '#lib/artifacts/view.ts';
	import {
		KINDS,
		compare,
		folderAnchor,
		imageFolders,
		kindAnchor,
		kindOf,
		placements
	} from '#lib/artifacts/browse.ts';
	import {
		combinedIncomplete,
		gapReason,
		gapReportKey,
		gappedArtifacts,
		gappedSections
	} from '#lib/report/gaps.ts';
	import { newestFirst } from '#lib/report/runs.ts';
	import { REPORT_TABS, TAB_ICONS, isSectionTab, parseTab, viewIcon } from '#lib/report/tabs.ts';
	import {
		INCOMPLETE_VERDICT,
		isDetection,
		verdictState,
		verdictStateLabel,
		type VerdictState
	} from '#lib/report/verdict.ts';
	import {
		aiSummary,
		findBlock,
		findImages,
		isProcessTree,
		findingSources,
		flattenSections,
		networkHosts,
		parseShown,
		pluginDisplayName,
		pluginKey,
		pluginStages,
		pluginTabs,
		scoreRows,
		signals,
		sourceLabel,
		tabContent,
		tabSources,
		findingTabSources,
		producerSources,
		shownFindings,
		uniqueTtps,
		type PluginView,
		type ReportSectionView,
		type TabContent
	} from '#lib/report/model.ts';
	import { setProcessContext } from '#lib/components/report/processes/context.ts';
	import { SectionLoader } from '#lib/report/sectionLoader.svelte.ts';
	import {
		addressSources,
		insideIds,
		tabFindings,
		withFindingTopics,
		type TopicFindings
	} from '#lib/report/findings/panels.ts';
	import type {
		Classification,
		PluginType,
		TaskGap,
		TaskIndicator,
		TaskReport,
		TaskVisibility
	} from '#lib/api/types.ts';
	import type { PageData } from './$types';

	interface Props {
		data: PageData;
	}

	let { data }: Props = $props();
	const sample = $derived(data.sample);
	const tasks = $derived(data.tasks);

	const runs = $derived(newestFirst(tasks));
	const activeRun = $derived<TaskReport | null>(data.activeRun);
	const aggregate = $derived(data.report.aggregate);

	/** Shows run `id`, or `combined`; its report loads on navigation. */
	function selectRun(id: string) {
		const url = new URL(page.url.href);
		url.searchParams.set('run', id);
		url.searchParams.delete('art');
		return goto(url, { replace: true, reset: false });
	}

	// ---- the run and its tree ----
	const runTask = $derived(activeRun?.task ?? null);
	const runOpen = $derived(runTask !== null && !isTerminalStatus(runTask.status));

	// One feed for the run's tree: its files fill the Artifacts tab, its jobs
	// sort plugins into Static and Dynamic and fill the run menu.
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

	// The run's indicators with their live verdict, for the Indicators tab.
	let taskIndicators = $state<TaskIndicator[]>([]);
	$effect(() => {
		const id = runTaskId;
		taskIndicators = [];
		if (id === null) return;
		// A status change (finished, or reopened by a rescan) refetches.
		void runStatus;
		let stale = false;
		getTaskIndicators(fetch, id)
			.then((r) => {
				if (!stale) taskIndicators = r.indicators;
			})
			.catch(() => {});
		return () => {
			stale = true;
		};
	});
	const liveIndicators = $derived(
		new Map(taskIndicators.map((i) => [`${i.kind}\u001f${i.value}`, i]))
	);

	// ---- the report model ----
	// The run's run data: collector bundles and network captures its
	// detonation produced, which plugins then analysed as artifacts of their
	// own (behaviour-detector's process tree and detections, Suricata and Zeek
	// on the capture). Those reports describe this run, so the page shows
	// them with the sample's own. `state` changes when their jobs do, so a
	// report that lands later is fetched then.
	const runData = $derived.by(() => {
		const tree = runFeed.tree;
		// Right after another run is opened the tree is still the last one's.
		if (!tree || tree.task_id !== runTaskId || tree.root_artifact_id === null) return [];
		const detonations = new Set(tree.jobs.filter((j) => j.kind === 'detonation').map((j) => j.id));
		return tree.edges
			.filter(
				(e) =>
					e.parent_artifact_id === tree.root_artifact_id &&
					(e.relation === 'output' || e.relation === 'pcap' || e.relation === 'telemetry') &&
					e.source_job_id !== null &&
					detonations.has(e.source_job_id)
			)
			.map((e) => ({
				id: e.child_artifact_id,
				producer: e.source_plugin,
				state: tree.jobs
					.filter((j) => j.artifact_id === e.child_artifact_id)
					.map((j) => `${j.id}:${j.state}`)
					.join(',')
			}))
			.filter((a) => a.state !== '');
	});
	const runDataKey = $derived(
		runTaskId === null ? '' : `${runTaskId}|${runData.map((a) => `${a.id}=${a.state}`).join(';')}`
	);
	let runDataViews = $state<PluginView[]>([]);
	$effect(() => {
		const key = runDataKey;
		const { taskId, artifacts, names } = untrack(() => ({
			taskId: runTaskId,
			artifacts: runData,
			names: new Map(data.plugins.map((p) => [p.plugin_name, pluginDisplayName(p)]))
		}));
		if (taskId === null || artifacts.length === 0) {
			runDataViews = [];
			return;
		}
		let cancelled = false;
		Promise.all(
			artifacts.map((a) =>
				getTaskReport(fetch, taskId, { artifactId: a.id, include: 'outline' })
					.then((r) =>
						r.plugins.map<PluginView>((p) => ({
							...p,
							artifactId: a.id,
							artifactLabel: a.producer ? (names.get(a.producer) ?? a.producer) : undefined
						}))
					)
					.catch(() => [])
			)
		).then((views) => {
			if (!cancelled && key === runDataKey) runDataViews = views.flat();
		});
		return () => {
			cancelled = true;
		};
	});
	const plugins = $derived<PluginView[]>([...data.plugins, ...runDataViews]);
	// Each installed plugin's type (host or guest) sharpens where its results go.
	let pluginTypes = $state(new Map<string, PluginType>());
	$effect(() => {
		listPlugins(fetch)
			.then((list) => (pluginTypes = new Map(list.map((p) => [p.name, p.plugin_type]))))
			.catch(() => {});
	});
	const stages = $derived(pluginStages(plugins, runFeed.tree, pluginTypes));
	// The views plugins added, each a tab after Dynamic.
	const extraTabs = $derived(pluginTabs(plugins));
	const artifactViews = $derived(runFeed.tree ? taskArtifactViews(runFeed.tree) : []);
	// What the static tab lists beside the plugins' sections: addresses in the
	// file, and the files taken out of it.
	const staticExtras = $derived.by(() => {
		const inside = runFeed.tree ? insideIds(runFeed.tree) : new Set<number>();
		return {
			addresses: addressSources(plugins.filter((p) => stages.get(pluginKey(p)) === 'static')),
			inside: artifactViews.filter((v) => inside.has(v.id))
		};
	});
	// Every tab of plugin sections, with its groups (one page each).
	const contents = $derived(
		new Map(
			['static', 'dynamic', ...extraTabs.map((t) => t.id)].map((id) => {
				const content = tabContent(plugins, stages, id);
				return [id, id === 'static' ? withFindingTopics(content, staticExtras) : content];
			})
		)
	);
	// The tab each section is in, for links to it.
	const sectionTabs = $derived.by(() => {
		// eslint-disable-next-line svelte/prefer-svelte-reactivity -- rebuilt whole, never mutated after
		const out = new Map<string, string>();
		for (const [t, content] of contents) {
			for (const s of flattenSections(content.topics)) out.set(s.anchor, t);
		}
		return out;
	});

	// ---- what the run's results are missing ----
	// Right after another run is opened the feed still has the last one's tree.
	const runTree = $derived(runFeed.tree?.task_id === runTaskId ? runFeed.tree : null);
	const gaps = $derived(runTree?.gaps ?? []);
	const incompleteFiles = $derived(runTree ? gappedArtifacts(runTree) : new Set<number>());
	/** The gaps of each section, by anchor; a gap goes with its section wherever that is. */
	const sectionGaps = $derived(
		gappedSections(
			gaps,
			[...contents.values()].flatMap((c) => c.topics.flatMap((t) => t.sections)),
			runTree?.root_artifact_id ?? null
		)
	);
	const incompleteSections = $derived(
		new Map([...sectionGaps].map(([anchor, list]) => [anchor, gapReason(list)]))
	);
	/** The run's detonations that ended, the sample's own without a file name. */
	const detonationEnds = $derived(
		(runTree?.jobs ?? []).flatMap((j) =>
			j.detonation_end
				? [
						{
							id: j.id,
							file:
								j.artifact_id === runTree?.root_artifact_id
									? null
									: fileName(runTree?.artifacts.find((a) => a.id === j.artifact_id)?.name ?? ''),
							end: j.detonation_end
						}
					]
				: []
		)
	);
	function gapSource(gap: TaskGap): string | null {
		if (!gap.plugin) return null;
		if (
			gap.kind !== 'gap' &&
			runTree?.jobs.some((j) => j.kind === 'detonation' && j.analyzer === gap.plugin)
		)
			return 'Detonation';
		const name = labels.get(gap.plugin) ?? gap.plugin;
		if (!gap.source) return name;
		const source = plugins
			.find((p) => p.plugin_name === gap.plugin)
			?.report?.sources?.find((s) => s.id === gap.source);
		return `${name} · ${source ? sourceLabel(source) : gap.source}`;
	}
	function gapLinks(gap: TaskGap): GapLinks {
		const section = [...sectionGaps].find(([, list]) => list.includes(gap))?.[0];
		const file = artifactViews.find((v) => v.id === gap.artifact_id);
		return {
			section: section === undefined ? null : sectionHref(section),
			file: file ? { href: artifactHref(file.id), name: file.name } : null,
			job: gap.job_id ?? null
		};
	}
	/** Whether a report, or one source of it, is missing data. */
	function reportIncomplete(key: string, source?: string): boolean {
		const root = runTree?.root_artifact_id ?? null;
		return gaps.some(
			(g) => gapReportKey(g, root) === key && (source === undefined || g.source === source)
		);
	}

	const ai = $derived(aiSummary(plugins));
	const allSignals = $derived(signals(plugins));
	const sources = $derived(findingSources(plugins));
	const ttps = $derived(uniqueTtps(aggregate.ttps));
	const hosts = $derived(networkHosts(aggregate.indicators));
	// What the Overview picks from: dynamic results first.
	const overviewSections = $derived<ReportSectionView[]>(
		flattenSections([
			...(contents.get('dynamic')?.topics ?? []),
			...(contents.get('static')?.topics ?? []),
			...extraTabs.flatMap((t) => contents.get(t.id)?.topics ?? [])
		])
	);
	const processTree = $derived.by(() => {
		const found = findBlock(
			overviewSections,
			'tree',
			(b) => isProcessTree(b) && b.nodes.length > 0
		);
		return found ? { nodes: found.block.nodes, section: found.section } : null;
	});
	const images = $derived(findImages(overviewSections));
	const breakdown = $derived(scoreRows(plugins));
	const labels = $derived(new Map(plugins.map((p) => [p.plugin_name, pluginDisplayName(p)])));

	const droppedFiles = $derived(artifactViews.filter((v) => v.group === 'file' && v.analyze));

	// ---- the sample ----
	const classification = $derived((aggregate.verdict as Classification | undefined) ?? 'unknown');
	// No verdict is not a score of 0: a score shows only when a plugin gave one,
	// and an open or failed run gets its own state instead.
	const verdict = $derived(
		verdictState(classification, aggregate.score, {
			running: activeRun ? runOpen : tasks.some((t) => !isTerminalStatus(t.status)),
			failed: activeRun
				? activeRun.task.status === 'failed'
				: tasks.length > 0 && tasks.every((t) => t.status === 'failed')
		})
	);
	const score = $derived(verdict === 'scored' ? (aggregate.score ?? null) : null);
	/** Some of what the shown results come from is missing. */
	const incomplete = $derived(
		runTask
			? runTask.partial || gaps.length > 0
			: combinedIncomplete(tasks, new Set(data.plugins.flatMap((p) => p.source_task_id ?? [])))
	);
	const verdictLabel = $derived(verdictStateLabel(verdict, classification, incomplete));

	// The Indicators tab's graph: each indicator placed by the stage that reported it.
	const indicatorGraphModel = $derived.by(() => {
		const liveOf = (kind: string, value: string) =>
			liveIndicators.get(`${kind}\u001f${value.trim().toLowerCase()}`) ??
			liveIndicators.get(`${kind}\u001f${value.trim()}`);
		return sampleGraph({
			sha256: sample.sha256,
			name: sampleName,
			type: null,
			magic: sample.file_type,
			size: sample.file_size,
			verdict: verdict === 'scored' ? classification : null,
			score,
			indicators: plugins.flatMap((p) =>
				(p.report?.indicators ?? []).map((i) => {
					const known = liveOf(i.kind, i.value);
					return {
						kind: i.kind,
						value: i.value,
						stage: stages.get(pluginKey(p)) ?? null,
						context: i.context ?? null,
						verdict: known?.verdict ?? null,
						score: known?.score ?? null
					};
				})
			)
		});
	});
	const sampleName = $derived(
		runTask?.target
			? fileName(runTask.target)
			: `${sample.sha256.slice(0, 12)}…${sample.sha256.slice(-6)}`
	);
	const shortType = $derived(sample.file_type.split(',')[0]);
	const tags = $derived(runTask?.tags ?? []);

	setProcessContext(() => ({
		sampleName: runTask?.target ? fileName(runTask.target) : null,
		techniques: new Map(aggregate.ttps.map((t) => [t.id, t.name])),
		requested: page.url.searchParams.get('process')
	}));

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
	const tab = $derived.by<string>(() => {
		const named = page.url.searchParams.get('tab');
		if (!named && pluginParam) return stages.get(pluginParam) ?? 'static';
		return parseTab(named, new Set(extraTabs.map((t) => t.id)));
	});
	const selectedArtifact = $derived.by<ArtifactView | null>(() => {
		const id = Number(page.url.searchParams.get('art'));
		return tab === 'artifacts' && id ? (artifactViews.find((v) => v.id === id) ?? null) : null;
	});

	function tabHref(id: string, art: number | null = null): string {
		// eslint-disable-next-line svelte/prefer-svelte-reactivity -- built and read once, never kept
		const params = new URLSearchParams(page.url.search);
		params.delete('plugin');
		params.delete('art');
		params.delete('process');
		// The plugin filter stays while moving within its tab.
		if (id !== tab) params.delete('show');
		if (id === 'overview') params.delete('tab');
		else params.set('tab', id);
		if (art !== null) params.set('art', String(art));
		const qs = params.toString();
		return qs ? `?${qs}` : page.url.pathname;
	}
	/** The tab of the section with element id `section-{anchor}`, scrolled to it. */
	function sectionHref(anchor: string): string {
		const at = sectionTabs.get(anchor);
		return at ? `${tabHref(at)}#section-${anchor}` : tabHref('overview');
	}
	/** The same with a process of the section's tree selected. */
	function processHref(anchor: string, process: string): string {
		const at = sectionTabs.get(anchor);
		if (!at) return tabHref('overview');
		return `${tabHref(at)}&process=${encodeURIComponent(process)}#section-${anchor}`;
	}
	const artifactHref = (id: number) => tabHref('artifacts', id);
	/** What one file's own report found, for the Artifacts tab's rows and details. */
	function loadArtifactHighlights(artifactId: number) {
		const taskId = runTaskId;
		if (taskId === null) return Promise.resolve(null);
		return getTaskReport(fetch, taskId, { artifactId }).then((r) => ({
			ttps: r.aggregate.ttps,
			indicators: r.aggregate.indicators
		}));
	}

	// ---- which plugins the open tab shows (`?show=`, cleared by tabHref) ----
	const shown = $derived(parseShown(page.url.searchParams.get('show')));
	const openSources = $derived(
		isSectionTab(tab)
			? tabSources(plugins, contents.get(tab) ?? { topics: [], failed: [] })
			: tab === 'artifacts'
				? producerSources(
						artifactViews.map((v) => v.producedBy),
						(name) => labels.get(name) ?? name
					)
				: tab === 'indicators'
					? findingTabSources(plugins)
					: []
	);
	/** The run's files the shown plugins made. */
	const shownArtifactViews = $derived(
		shown && tab === 'artifacts'
			? artifactViews.filter((v) => v.producedBy !== null && shown.has(v.producedBy))
			: artifactViews
	);
	/** The indicators and techniques the shown plugins reported. */
	const shownIndicators = $derived(
		shownFindings(aggregate.indicators, ttps, plugins, tab === 'indicators' ? shown : null)
	);
	/** Who reported each of them, among the shown plugins. */
	const shownSources = $derived(
		tab === 'indicators' && shown
			? findingSources(plugins.filter((p) => shown.has(pluginKey(p))))
			: sources
	);
	/** The open tab's content with only the shown plugins' results. */
	const openContent = $derived.by<TabContent>(() => {
		const all = contents.get(tab) ?? { topics: [], failed: [] };
		const keys = shown;
		if (!keys || !isSectionTab(tab)) return all;
		const content = tabContent(
			plugins.filter((p) => keys.has(pluginKey(p))),
			stages,
			tab
		);
		if (tab !== 'static') return content;
		return withFindingTopics(content, {
			addresses: staticExtras.addresses.filter((a) => keys.has(a.report)),
			inside: staticExtras.inside
		});
	});
	function showPlugins(keys: string[] | null) {
		const url = new URL(page.url.href);
		if (keys) url.searchParams.set('show', keys.join(','));
		else url.searchParams.delete('show');
		return goto(url, { replace: true, reset: false });
	}

	// An old plugin link (`?plugin=`) opens that plugin's first section, once.
	let scrolledToPlugin = '';
	$effect(() => {
		const name = pluginParam;
		if (!name || scrolledToPlugin === `${tab}:${name}`) return;
		const first = flattenSections(contents.get(tab)?.topics ?? []).find(
			(s) => s.pluginName === name
		);
		if (!first) return;
		scrolledToPlugin = `${tab}:${name}`;
		tick().then(() =>
			document.getElementById(`section-${first.anchor}`)?.scrollIntoView({ block: 'start' })
		);
	});

	// ---- full sections ----
	// The page has report outlines; the blocks they left out load per section
	// as it comes into view. One loader per run (or per sample rollup), so a
	// section loads once.
	const loaderKey = $derived(
		runTaskId !== null
			? `run:${runTaskId}`
			: `sample:${plugins.map((p) => `${p.plugin_name}@${p.source_task_id ?? ''}`).join(',')}`
	);
	const loader = $derived.by(() => {
		void loaderKey;
		const { taskId, sha } = untrack(() => ({ taskId: runTaskId, sha: sample.sha256 }));
		return new SectionLoader(async (key, ids) => {
			const view = untrack(() => plugins.find((p) => pluginKey(p) === key));
			const pluginName = view?.plugin_name ?? key;
			const res =
				taskId !== null
					? await getPluginReport(fetch, taskId, pluginName, {
							artifactId: view?.artifactId,
							sections: ids
						})
					: await getSamplePluginReport(fetch, sha, pluginName, { sections: ids });
			return res.report?.sections ?? [];
		});
	});

	// The open tab's files, registry, network and detections, each merged from
	// every plugin that reported them.
	const findings = $derived.by<Map<string, TopicFindings>>(() => {
		if (!isSectionTab(tab)) return new Map();
		const content = openContent;
		const { addresses, inside } =
			tab === 'static' ? staticExtras : { addresses: [], inside: [] as ArtifactView[] };
		return tabFindings({
			content,
			loaded: (key, id) => loader.get(key, id),
			sampleName: runTask?.target ? fileName(runTask.target) : null,
			addresses: shown ? addresses.filter((a) => shown.has(a.report)) : addresses,
			inside,
			kept: droppedFiles.filter((v) => !staticExtras.inside.includes(v)),
			artifactHref
		});
	});

	// ---- actions ----
	let runMenu = $state<RunMenuView | null>(null);
	/** The job a gap led to, while the run menu is open for it. */
	let gapJob = $state<number | null>(null);
	$effect(() => {
		if (runMenu === null) gapJob = null;
	});

	// Only the owner (or a holder of `task:all`) may change who sees a run.
	const canSetVisibility = $derived(
		runTask !== null &&
			auth.can('task:create') &&
			(runTask.owner_id === auth.user?.id || auth.can('task:all'))
	);
	let settingVisibility = $state(false);
	async function setVisibility(next: TaskVisibility) {
		if (!runTask || settingVisibility) return;
		settingVisibility = true;
		try {
			await setTaskVisibility(fetch, runTask.id, next);
			toasts.push({ kind: 'success', message: `Task #${runTask.id} is now ${next}.` });
			await invalidate('malbox:sample');
		} catch (err) {
			const msg = isApiError(err) ? err.message : 'Visibility change failed.';
			toasts.push({ kind: 'error', message: msg });
		} finally {
			settingVisibility = false;
		}
	}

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

	let rescanConfig = $state.raw<SubmissionConfig>(defaultConfig());
	let rescanOpen = $state(false);
	let rescanning = $state(false);

	async function handleRescan() {
		if (rescanning) return;
		rescanning = true;
		try {
			const { task_id } = await rescanSample(fetch, sample.id, toSubmissionFields(rescanConfig));
			toasts.push({ kind: 'success', message: `Re-analysis task #${task_id} submitted.` });
			await invalidate('malbox:sample');
			await selectRun(String(task_id));
		} catch (err) {
			toasts.push({ kind: 'error', message: submissionError(err, 'Re-analysis failed.') });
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
			{ label: 'Status', value: taskStatusLabel(runTask.status), incomplete },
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

	const showRawFiles = $derived(
		runTaskId !== null && (auth.can('artifact:download') || auth.can('log:read'))
	);

	// ---- the sidebar: the report's views, the open one's sections ----
	const overviewSubs = $derived.by<ReportNavSub[]>(() => {
		const subs: ReportNavSub[] = [];
		if (ai) subs.push({ id: 'ov-summary', label: 'Summary' });
		if (allSignals.length)
			subs.push({ id: 'signals', label: 'Signals', meta: String(allSignals.length) });
		if (processTree) subs.push({ id: 'ov-tree', label: 'Processes' });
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
	// A tab's topics, each with its sections (shown while the topic is in
	// view), nested sections indented; first, what didn't finish.
	const topicSubs = (content: TabContent, found: Map<string, TopicFindings>): ReportNavSub[] => {
		const subs: ReportNavSub[] = [];
		if (content.failed.length > 0) {
			subs.push({
				id: 'failed',
				label: "Didn't finish",
				meta: String(content.failed.length),
				tone: 'danger'
			});
		}
		const addSections = (sections: ReportSectionView[], depth: number, group: string) =>
			sections.forEach((s) => {
				subs.push({
					id: s.anchor,
					label: s.title,
					depth,
					group
				});
				addSections(s.children, depth + 1, group);
			});
		for (const t of content.topics) {
			// A finding component is the topic; only what stays beside it is listed under it.
			const sections = found.get(t.id)?.rest ?? t.sections;
			subs.push({
				id: t.anchor,
				label: t.label,
				...(sections.length > 0 && { meta: String(sections.length) })
			});
			addSections(sections, 1, t.anchor);
		}
		return subs;
	};
	// Files as the Artifacts tab groups them: its kinds, and under the kind
	// being read its files (image folders for images), a few at most.
	const NAV_FILES = 8;
	const artifactSubs = $derived.by<ReportNavSub[]>(() => {
		const place = placements(artifactViews);
		const nameOf = (v: ArtifactView) => place.get(v.id)?.name ?? v.name;
		const order = compare('notable', nameOf, () => undefined);
		const subs: ReportNavSub[] = [];
		for (const k of KINDS) {
			const files = artifactViews.filter((v) => kindOf(v) === k.id).sort(order);
			if (files.length === 0) continue;
			const anchor = kindAnchor(k.id);
			subs.push({ id: anchor, label: k.label, meta: String(files.length) });
			if (k.id === 'image') {
				const folders = imageFolders(files, place);
				if (folders.length < 2) continue;
				for (const f of folders) {
					subs.push({
						id: folderAnchor(f.key),
						label: f.key ? (f.key.split('.').pop() ?? f.key) : 'Other images',
						meta: String(f.files.length),
						depth: 1,
						group: anchor
					});
				}
				continue;
			}
			const listed = files.slice(0, NAV_FILES);
			if (
				selectedArtifact &&
				files.includes(selectedArtifact) &&
				!listed.includes(selectedArtifact)
			)
				listed.push(selectedArtifact);
			for (const v of listed) {
				subs.push({
					id: `art-file-${v.id}`,
					label: truncateMiddle(nameOf(v), SIDEBAR_NAME_MAX + 6),
					href: artifactHref(v.id),
					depth: 1,
					group: anchor,
					current: selectedArtifact?.id === v.id,
					dimmed: v.state === 'dropped'
				});
			}
			if (files.length > listed.length) {
				subs.push({
					id: `${anchor}-more`,
					label: `${files.length - listed.length} more`,
					href: `${tabHref('artifacts')}#section-${anchor}`,
					depth: 1,
					group: anchor,
					dimmed: true
				});
			}
		}
		return subs;
	});
	// Plugins' views go after Dynamic; past a few they move into a "More" menu.
	const INLINE_PLUGIN_TABS = 3;
	const allTabs = $derived.by(() => {
		const builtins = REPORT_TABS.map((t) => ({
			id: t.id as string,
			label: t.label as string,
			short: t.short as string,
			icon: TAB_ICONS[t.id]
		}));
		const at = builtins.findIndex((t) => t.id === 'dynamic') + 1;
		const added = extraTabs.map((t) => ({
			id: t.id,
			label: t.label,
			short: t.label,
			icon: viewIcon(t.icon)
		}));
		return [...builtins.slice(0, at), ...added, ...builtins.slice(at)];
	});
	const panelOpen = $derived(sidebar.panelOpen(page.url.pathname));
	const viewLabel = $derived(allTabs.find((t) => t.id === tab)?.label ?? 'Overview');
	const overflowIds = $derived(new Set(extraTabs.slice(INLINE_PLUGIN_TABS).map((t) => t.id)));
	const barTabs = $derived(allTabs.filter((t) => !overflowIds.has(t.id)));
	const overflowTabs = $derived(allTabs.filter((t) => overflowIds.has(t.id)));
	const navViews = $derived.by<ReportNavView[]>(() =>
		allTabs.map((t) => {
			const subs: ReportNavSub[] =
				t.id === 'overview'
					? overviewSubs
					: isSectionTab(t.id)
						? topicSubs(
								t.id === tab ? openContent : (contents.get(t.id) ?? { topics: [], failed: [] }),
								t.id === tab ? findings : new Map()
							)
						: t.id === 'artifacts'
							? artifactSubs
							: t.id === 'indicators'
								? [
										{
											id: 'ind-iocs',
											label: 'Indicators',
											meta: String(aggregate.indicators.length)
										},
										{ id: 'ind-attack', label: 'MITRE ATT&CK', meta: String(ttps.length) }
									]
								: [
										{ id: 'det-file', label: 'File' },
										{ id: 'det-run', label: 'This run' },
										...(breakdown.length ? [{ id: 'det-score', label: 'Score breakdown' }] : []),
										...(showRawFiles ? [{ id: 'det-logs', label: 'Logs and telemetry' }] : [])
									];
			const count =
				t.id === 'artifacts' && artifactViews.length
					? String(artifactViews.length)
					: t.id === 'indicators' && aggregate.indicators.length
						? String(aggregate.indicators.length)
						: undefined;
			return {
				id: t.id,
				label: t.short,
				icon: t.icon,
				count,
				href: tabHref(t.id),
				active: tab === t.id,
				subs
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
			analyzing: verdict === 'analyzing',
			incomplete: incomplete && verdict !== 'failed',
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
	// The runs' own status, and whether each is complete, is loaded with the
	// sample. A finished run can change too: analysing one of its files again
	// reopens it.
	const runIds = $derived(tasks.map((t) => t.id).join(','));
	$effect(() => {
		const ids = new Set(runIds.split(',').map(Number));
		const refresh = () => {
			if (runTaskId !== null) void runFeed.load(runTaskId);
			return invalidate('malbox:sample');
		};
		return refreshOnEvents({}, refresh, {
			filter: (e) => e.kind === 'task' && ids.has(e.task_id)
		});
	});

	const BUTTON =
		'inline-flex h-8 items-center gap-1.5 rounded-lg border border-[var(--color-border)] px-3 text-[13px] font-medium text-[var(--color-text-primary)] transition-colors hover:bg-[var(--color-bg-tertiary)] disabled:cursor-not-allowed disabled:opacity-50';
	const VERDICT_TONE: Record<Classification, string> = {
		malicious: 'text-red-400',
		suspicious: 'text-amber-400',
		clean: 'text-emerald-400',
		unknown: 'text-[var(--color-text-secondary)]'
	};
	const STATE_TONE: Record<Exclude<VerdictState, 'scored'>, string> = {
		analyzing: 'text-[var(--color-text-primary)]',
		failed: 'text-red-300',
		none: 'text-[var(--color-text-secondary)]'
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
		<ScoreCircle
			{score}
			{classification}
			analyzing={verdict === 'analyzing'}
			incomplete={incomplete && verdict !== 'failed'}
			size={64}
			showLabel={false}
		/>
		<div class="flex min-w-0 flex-[1_1_420px] flex-col gap-1">
			<div class="flex flex-wrap items-baseline gap-x-3 gap-y-1">
				<h1 class="heading-1 break-all" title={sampleName}>
					{truncateMiddle(sampleName)}
				</h1>
				<span
					class="text-sm font-semibold {verdict === 'scored' && verdictLabel !== INCOMPLETE_VERDICT
						? VERDICT_TONE[classification]
						: STATE_TONE[verdict === 'scored' ? 'none' : verdict]}">{verdictLabel}</span
				>
				{#if score !== null}
					<span class="text-[13px] text-[var(--color-text-secondary)]">{score} / 100</span>
				{/if}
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
			<RunMenu
				{runs}
				activeId={data.activeRunId}
				run={runTask}
				tree={runFeed.tree}
				pluginName={(name) => labels.get(name) ?? name}
				{canSetVisibility}
				busy={settingVisibility}
				{canceling}
				bind:view={runMenu}
				job={gapJob}
				onselect={selectRun}
				onvisibility={setVisibility}
				oncancel={handleCancel}
			/>
			<button
				type="button"
				disabled={rescanning}
				onclick={() => (rescanOpen = true)}
				class={BUTTON}
			>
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
				{rescanning ? 'Submitting…' : 'Re-analyze'}
			</button>
			<OptionsDialog
				open={rescanOpen}
				config={rescanConfig}
				submitLabel="Re-analyze"
				lastRun={runTree}
				disabled={rescanning}
				onchange={(c) => (rescanConfig = c)}
				onsubmit={handleRescan}
				onclose={() => (rescanOpen = false)}
			/>
		</div>
	</header>

	{#if gaps.length > 0}
		{#key `${runTaskId}:${tab}`}
			<GapBanner
				{gaps}
				compact={tab !== 'overview'}
				detected={isDetection(classification)}
				sourceName={gapSource}
				links={gapLinks}
				onOpenJob={(id) => {
					gapJob = id;
					runMenu = 'jobs';
				}}
			/>
		{/key}
	{/if}

	<!-- Tabs: the sidebar's panel lists the views while it shows, so the page
	     names the open one as its h2 (sample h1, view h2, topic h3); with the
	     panel hidden the tabs come back and the h2 stays for screen readers. -->
	<div class="mb-7 flex flex-wrap items-center gap-1 border-b border-[var(--color-border)]/60 pb-3">
		{#if panelOpen}
			<h2 class="heading-2 flex h-8 items-center">{viewLabel}</h2>
		{:else}
			<h2 class="sr-only">{viewLabel}</h2>
			<nav aria-label="Report" class="contents">
				{#each barTabs as t (t.id)}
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
				{#if overflowTabs.length > 0}
					{@const current = overflowTabs.find((t) => t.id === tab)}
					<details class="relative">
						<summary
							class="inline-flex h-8 cursor-pointer list-none items-center gap-1 rounded-lg px-3 text-[13px] font-medium transition-colors {current
								? 'bg-[var(--color-bg-card)] text-[var(--color-text-primary)]'
								: 'text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)]'}"
						>
							{current?.label ?? 'More'}
							<svg class="size-3.5" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true"
								><path
									fill-rule="evenodd"
									d="M5.22 8.22a.75.75 0 0 1 1.06 0L10 11.94l3.72-3.72a.75.75 0 1 1 1.06 1.06l-4.25 4.25a.75.75 0 0 1-1.06 0L5.22 9.28a.75.75 0 0 1 0-1.06Z"
									clip-rule="evenodd"
								/></svg
							>
						</summary>
						<div
							class="absolute left-0 z-20 mt-1 flex min-w-48 flex-col gap-0.5 rounded-lg border border-[var(--color-border)] bg-[var(--color-bg-secondary)] p-1 shadow-lg"
						>
							{#each overflowTabs as t (t.id)}
								<a
									href={tabHref(t.id)}
									aria-current={tab === t.id ? 'page' : undefined}
									onclick={(e) => e.currentTarget.closest('details')?.removeAttribute('open')}
									class="flex h-8 items-center rounded-md px-3 text-[13px] font-medium transition-colors {tab ===
									t.id
										? 'bg-[var(--color-bg-card)] text-[var(--color-text-primary)]'
										: 'text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)]'}"
									>{t.label}</a
								>
							{/each}
						</div>
					</details>
				{/if}
			</nav>
		{/if}
		{#if openSources.length > 1}
			<div class="ml-auto">
				<PluginFilter sources={openSources} {shown} onchange={showPlugins} />
			</div>
		{/if}
	</div>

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
			incomplete={incompleteFiles}
			{sectionHref}
			{processHref}
			tabHref={(t) => tabHref(t)}
			{artifactHref}
		/>
	{:else if isSectionTab(tab)}
		{#if tab === 'dynamic' && detonationEnds.length > 0}
			{#key runTaskId}<DetonationNotice ends={detonationEnds} />{/key}
		{/if}
		<AnalysisTab
			content={openContent}
			{loader}
			{findings}
			incomplete={incompleteSections}
			emptyText={runOpen
				? 'Analysis in progress. Results appear here as plugins finish.'
				: tab === 'static'
					? 'No static analysis results for this run.'
					: tab === 'dynamic'
						? detonationEnds.length > 0
							? 'The detonation gave no results.'
							: 'This run has no dynamic analysis results. The sample may not have been detonated.'
						: 'No results in this view.'}
			onOpenJobs={() => (runMenu = 'jobs')}
		/>
	{:else if tab === 'artifacts'}
		<ArtifactsTab
			views={shownArtifactViews}
			selected={selectedArtifact}
			loading={runTaskId !== null && !runFeed.tree && !runFeed.error}
			error={runTaskId === null ? 'Pick a run to see its files.' : runFeed.error}
			{runOpen}
			incomplete={incompleteFiles}
			progress={(id) => runFeed.artifactProgress(id)}
			{artifactHref}
			listHref={tabHref('artifacts')}
			loadHighlights={loadArtifactHighlights}
			reportHref={(v) => (v.analyze && v.sha256 ? `/samples/${v.sha256}` : null)}
			pluginName={(name) => labels.get(name) ?? name}
			downloadAllHref={null}
		/>
	{:else if tab === 'indicators'}
		<IndicatorsTab
			indicators={shownIndicators.indicators}
			ttps={shownIndicators.ttps}
			indicatorSources={shownSources.indicators}
			ttpSources={shownSources.ttps}
			live={liveIndicators}
			graph={indicatorGraphModel}
		/>
	{:else}
		<DetailsTab
			{sample}
			{runFacts}
			scoreRows={breakdown}
			isIncomplete={reportIncomplete}
			{score}
			analyzing={verdict === 'analyzing'}
			rawFiles={showRawFiles
				? {
						tree: runTree,
						error: runFeed.error,
						runOpen,
						pluginName: (name) => labels.get(name) ?? name
					}
				: null}
		/>
	{/if}

	<div class="h-12"></div>
</div>
