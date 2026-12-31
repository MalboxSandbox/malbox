<script lang="ts">
	import type { Indicator, Ttp } from '#lib/api/types.ts';
	import type { ArtifactView } from '#lib/artifacts/view.ts';
	import type { AiSummary, ReportSectionView, Signal, SignalSeverity } from '#lib/report/model.ts';
	import { groupByTactic } from '#lib/report/tactics.ts';
	import { kindLabel } from '#lib/indicators/kinds.ts';
	import { resolveArtifact } from '../artifact';
	import ReportSection from '../ReportSection.svelte';
	import SourceChip from '../SourceChip.svelte';
	import FileIcon from '../FileIcon.svelte';
	import VerdictPill from '../VerdictPill.svelte';
	import { goto } from '$app/navigation';
	import { buildProcessGraph, processCount } from '#lib/report/processes.ts';
	import Processes from '../processes/Processes.svelte';
	import type { TreeNode } from '#lib/api/types.ts';

	/**
	 * The whole analysis at a glance: what the AI plugin made of it, the
	 * signals every plugin raised, what the sample did and where it reached.
	 * Each part links to where its details are.
	 */
	interface Props {
		ai: AiSummary | null;
		signals: Signal[];
		/** The first process tree a plugin reported, with its section. */
		processTree: { nodes: TreeNode[]; section: ReportSectionView } | null;
		images: { artifact: string; caption?: string; section: ReportSectionView }[];
		ttps: Ttp[];
		ttpSources: Map<string, string>;
		hosts: Indicator[];
		hostSources: Map<string, string>;
		droppedFiles: ArtifactView[];
		/** Files some of whose analysis is missing. */
		incomplete: ReadonlySet<number>;
		/** Where a section of a results tab is, by its element id. */
		sectionHref: (anchor: string) => string;
		/** The same with a process of its tree selected. */
		processHref: (anchor: string, process: string) => string;
		tabHref: (tab: 'artifacts' | 'indicators' | 'dynamic') => string;
		artifactHref: (id: number) => string;
	}
	let {
		ai,
		signals,
		processTree,
		images,
		ttps,
		ttpSources,
		hosts,
		hostSources,
		droppedFiles,
		incomplete,
		sectionHref,
		processHref,
		tabHref,
		artifactHref
	}: Props = $props();

	const COLUMNS: { key: SignalSeverity; label: string; tone: string }[] = [
		{ key: 'malicious', label: 'Malicious', tone: 'text-red-400' },
		{ key: 'suspicious', label: 'Suspicious', tone: 'text-amber-400' },
		{ key: 'info', label: 'Informational', tone: 'text-[var(--color-text-secondary)]' }
	];
	const columns = $derived(
		COLUMNS.map((c) => ({ ...c, items: signals.filter((s) => s.severity === c.key) })).filter(
			(c) => c.items.length > 0
		)
	);
	const pluginCount = $derived(new Set(signals.map((s) => s.pluginName)).size);
	const tactics = $derived(groupByTactic(ttps));
	const ttpPlugins = $derived(new Set(ttps.map((t) => ttpSources.get(t.id)).filter(Boolean)).size);

	/** What a file without a verdict shows instead; undefined once its analysis is over. */
	function unanalysed(f: ArtifactView): string | undefined {
		if (f.state === 'done') return undefined;
		if (f.state === 'canceled') return 'Canceled';
		return f.state === 'dropped' ? 'Not analysed' : 'Pending';
	}
	function attackUrl(id: string): string {
		return `https://attack.mitre.org/techniques/${id.replace('.', '/')}/`;
	}
</script>

<div class="flex flex-col gap-8">
	{#if ai}
		<section id="section-ov-summary" class="flex max-w-[920px] scroll-mt-6 flex-col gap-2.5">
			<div class="flex flex-wrap items-center gap-x-2.5 gap-y-1.5">
				<span class="inline-flex items-center gap-1.5 text-[13px] font-medium text-[#8b9cfc]">
					<svg
						viewBox="0 0 24 24"
						fill="none"
						stroke="currentColor"
						stroke-width="2"
						stroke-linecap="round"
						stroke-linejoin="round"
						class="size-4"
						aria-hidden="true"
						><path
							d="M9.937 15.5A2 2 0 0 0 8.5 14.063l-6.135-1.582a.5.5 0 0 1 0-.962L8.5 9.936A2 2 0 0 0 9.937 8.5l1.582-6.135a.5.5 0 0 1 .963 0L14.063 8.5A2 2 0 0 0 15.5 9.937l6.135 1.581a.5.5 0 0 1 0 .964L15.5 14.063a2 2 0 0 0-1.437 1.437l-1.582 6.135a.5.5 0 0 1-.963 0z"
						/><path d="M20 3v4" /><path d="M22 5h-4" /><path d="M4 17v2" /><path d="M5 18H3" /></svg
					>
					AI summary
				</span>
				<span class="ml-auto"><SourceChip source={ai.source} /></span>
			</div>
			<p class="whitespace-pre-line text-[15px] leading-6 text-[var(--color-text-primary)]">
				{ai.text}
			</p>
		</section>
	{/if}

	{#if columns.length > 0}
		<ReportSection
			id="signals"
			title="Signals"
			meta="{signals.length} from {pluginCount} {pluginCount === 1 ? 'plugin' : 'plugins'}"
		>
			<div
				class="grid gap-8"
				style="grid-template-columns: repeat(auto-fit, minmax(min(100%, 300px), 1fr))"
			>
				{#each columns as col (col.key)}
					<div class="flex min-w-0 flex-col">
						<div class="flex items-baseline gap-2 pb-2.5">
							<span class="text-[13px] font-semibold {col.tone}">{col.label}</span>
							<span class="text-[13px] text-[var(--color-text-secondary)]">{col.items.length}</span>
						</div>
						<div class="report-list flex flex-col border-y border-[var(--color-border)]/60">
							{#each col.items as s, i (i)}
								<a
									href={sectionHref(s.anchor)}
									class="flex flex-col gap-0.5 px-2 py-2.5 transition-colors hover:bg-[var(--color-bg-tertiary)]"
								>
									<span class="text-[13px] font-medium text-[var(--color-text-primary)]"
										>{s.title}</span
									>
									<SourceChip variant="inline" source="{s.pluginLabel} · {s.sectionTitle}" />
								</a>
							{/each}
						</div>
					</div>
				{/each}
			</div>
		</ReportSection>
	{/if}

	{#if processTree}
		<ReportSection
			id="ov-tree"
			title="Processes"
			meta={processCount(buildProcessGraph(processTree.nodes))}
			source={processTree.section.source}
		>
			{#snippet actions()}
				<a
					href={sectionHref(processTree.section.anchor)}
					class="text-[13px] font-medium text-[var(--color-accent-hover)]"
					>Open in dynamic analysis</a
				>
			{/snippet}
			<Processes
				nodes={processTree.nodes}
				onopen={(id) => goto(processHref(processTree.section.anchor, id))}
			/>
		</ReportSection>
	{/if}

	{#if images.length > 0}
		<ReportSection
			id="ov-shots"
			title="Screenshots"
			meta={String(images.length)}
			source={images[0].section.source}
		>
			<div
				class="grid gap-4"
				style="grid-template-columns: repeat(auto-fill, minmax(min(100%, 240px), 1fr))"
			>
				{#each images as img, i (i)}
					{@const link = resolveArtifact(img.artifact, img.section.artifacts)}
					<a
						href={link ? artifactHref(link.artifact_id) : sectionHref(img.section.anchor)}
						class="flex flex-col gap-2 rounded-lg"
					>
						<span
							class="flex aspect-[16/10] w-full items-center justify-center overflow-hidden rounded-lg border border-[var(--color-border)]/60 bg-[var(--color-bg-secondary)]"
						>
							{#if link}
								<img
									src={link.url}
									alt={img.caption ?? img.artifact}
									class="h-full w-full object-cover"
								/>
							{/if}
						</span>
						<span class="truncate px-0.5 text-xs text-[var(--color-text-secondary)]"
							>{img.caption ?? img.artifact}</span
						>
					</a>
				{/each}
			</div>
		</ReportSection>
	{/if}

	{#if tactics.length > 0}
		<ReportSection
			id="ov-attack"
			title="MITRE ATT&CK"
			meta="{ttps.length} {ttps.length === 1
				? 'technique'
				: 'techniques'} across {tactics.length} {tactics.length === 1
				? 'tactic'
				: 'tactics'}{ttpPlugins > 0
				? `, mapped by ${ttpPlugins} ${ttpPlugins === 1 ? 'plugin' : 'plugins'}`
				: ''}"
		>
			{#snippet actions()}
				<a
					href={tabHref('indicators')}
					class="text-[13px] font-medium text-[var(--color-accent-hover)]">All indicators</a
				>
			{/snippet}
			<div class="overflow-x-auto">
				<div
					class="grid gap-3"
					style="grid-template-columns: repeat({tactics.length}, minmax(136px, 1fr)); min-width: {tactics.length *
						148}px"
				>
					{#each tactics as group (group.tactic)}
						<div class="flex min-w-0 flex-col gap-1.5">
							<div
								class="flex items-baseline justify-between gap-1.5 border-b border-[var(--color-border)]/60 pb-2"
							>
								<span class="text-xs font-semibold text-[var(--color-text-primary)]"
									>{group.tactic}</span
								>
								<span class="text-xs text-[var(--color-text-secondary)]">{group.ttps.length}</span>
							</div>
							{#each group.ttps as t (t.id)}
								<a
									href={attackUrl(t.id)}
									target="_blank"
									rel="noopener"
									title={t.evidence}
									class="flex flex-col gap-0.5 rounded-lg bg-[var(--color-bg-secondary)] px-2.5 py-2 transition-colors hover:bg-[var(--color-bg-tertiary)]"
								>
									<span class="text-[11px] font-medium text-[var(--color-text-secondary)]"
										>{t.id}</span
									>
									<span class="text-[13px] leading-[18px] text-[var(--color-text-primary)]"
										>{t.name}</span
									>
									{#if ttpSources.get(t.id)}
										<span class="mt-1"
											><SourceChip variant="inline" source={ttpSources.get(t.id)!} /></span
										>
									{/if}
								</a>
							{/each}
						</div>
					{/each}
				</div>
			</div>
		</ReportSection>
	{/if}

	{#if hosts.length > 0 || droppedFiles.length > 0}
		<div
			class="grid gap-10"
			style="grid-template-columns: repeat(auto-fit, minmax(min(100%, 420px), 1fr))"
		>
			{#if hosts.length > 0}
				<ReportSection id="ov-hosts" title="Contacted hosts" meta={String(hosts.length)}>
					{#snippet actions()}
						<a
							href={tabHref('indicators')}
							class="text-[13px] font-medium text-[var(--color-accent-hover)]">Indicators</a
						>
					{/snippet}
					<div class="report-list flex flex-col border-y border-[var(--color-border)]/60">
						{#each hosts as h (h.value)}
							<div
								class="grid min-h-[52px] grid-cols-[minmax(0,1fr)_auto] items-center gap-3 px-3 py-2"
							>
								<span class="flex min-w-0 flex-col gap-0.5">
									<span class="truncate text-[13px] font-medium text-[var(--color-text-primary)]"
										>{h.value}</span
									>
									<span class="truncate text-xs text-[var(--color-text-secondary)]"
										>{h.context ?? kindLabel(h.kind)}</span
									>
								</span>
								{#if hostSources.get(h.value)}
									<SourceChip source={hostSources.get(h.value)!} />
								{/if}
							</div>
						{/each}
					</div>
				</ReportSection>
			{/if}
			{#if droppedFiles.length > 0}
				<ReportSection
					id="ov-files"
					title="Files analysed as samples"
					meta={String(droppedFiles.length)}
				>
					{#snippet actions()}
						<a
							href={tabHref('artifacts')}
							class="text-[13px] font-medium text-[var(--color-accent-hover)]">Artifacts</a
						>
					{/snippet}
					<div class="report-list flex flex-col border-y border-[var(--color-border)]/60">
						{#each droppedFiles as f (f.id)}
							<a
								href={artifactHref(f.id)}
								class="grid min-h-[52px] grid-cols-[32px_minmax(0,1fr)_auto] items-center gap-3 px-3 py-2 transition-colors hover:bg-[var(--color-bg-tertiary)]"
							>
								<FileIcon file={f} />
								<span class="flex min-w-0 flex-col gap-0.5">
									<span class="truncate text-[13px] font-medium text-[var(--color-text-primary)]"
										>{f.name}</span
									>
									<span class="truncate text-xs text-[var(--color-text-secondary)]"
										>{f.relation ?? f.type}{f.parentName ? ` from ${f.parentName}` : ''}</span
									>
								</span>
								<VerdictPill
									classification={f.verdict?.classification ?? null}
									score={f.verdict?.score ?? null}
									label={f.verdict ? undefined : unanalysed(f)}
									incomplete={incomplete.has(f.id)}
								/>
							</a>
						{/each}
					</div>
				</ReportSection>
			{/if}
		</div>
	{/if}

	{#if !ai && columns.length === 0 && !processTree && tactics.length === 0 && hosts.length === 0}
		<p class="text-sm text-[var(--color-text-secondary)]">
			Nothing to summarise yet. Results appear here as plugins finish.
		</p>
	{/if}
</div>
