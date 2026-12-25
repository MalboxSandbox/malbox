<script lang="ts">
	import { formatBytes, truncateMiddle } from '#lib/api/format.ts';
	import type { ArtifactGroup, ArtifactView } from '#lib/artifacts/view.ts';
	import CopyButton from '#lib/components/ui/CopyButton.svelte';
	import FileIcon from '../FileIcon.svelte';
	import VerdictPill from '../VerdictPill.svelte';
	import SourceChip from '../SourceChip.svelte';
	import ScoreCircle from '../ScoreCircle.svelte';
	import ArtifactInlinePreview from '../artifacts/ArtifactInlinePreview.svelte';

	/**
	 * The run's files. With none selected, every file grouped by kind; with one
	 * selected (from the list or the sidebar), that file's page.
	 */
	interface Props {
		views: ArtifactView[];
		selected: ArtifactView | null;
		loading: boolean;
		error: string | null;
		runOpen: boolean;
		/** Live completion (0–1) of a file still under analysis. */
		progress: (id: number) => number | null;
		artifactHref: (id: number) => string;
		listHref: string;
		/** Report page of a file analysed as a sample of its own. */
		reportHref: (v: ArtifactView) => string | null;
		/** Readable name of the plugin that made a file. */
		pluginName: (name: string) => string;
		downloadAllHref: string | null;
	}
	let {
		views,
		selected,
		loading,
		error,
		runOpen,
		progress,
		artifactHref,
		listHref,
		reportHref,
		pluginName,
		downloadAllHref
	}: Props = $props();

	const GROUPS: { key: ArtifactGroup; label: string; hint: string }[] = [
		{ key: 'file', label: 'Dropped and extracted', hint: 'Analysed as samples when possible' },
		{ key: 'capture', label: 'Captures', hint: 'Memory, network and behaviour telemetry' },
		{ key: 'output', label: 'Outputs', hint: 'Screenshots and decoded data' }
	];
	const groups = $derived(
		GROUPS.map((g) => ({ ...g, rows: views.filter((v) => v.group === g.key) })).filter(
			(g) => g.rows.length > 0
		)
	);

	const ORIGIN: Record<string, string> = {
		dropped: 'Dropped',
		extracted: 'Extracted',
		unpacked: 'Unpacked',
		downloaded: 'Downloaded',
		memdump: 'Memory dump',
		pcap: 'Network capture',
		telemetry: 'Telemetry',
		output: 'Plugin output'
	};
	function origin(v: ArtifactView): string {
		const how = (v.relation && ORIGIN[v.relation]) || 'Stored';
		return v.parentName &&
			v.relation !== 'pcap' &&
			v.relation !== 'output' &&
			v.relation !== 'telemetry'
			? `${how} from ${v.parentName}`
			: how;
	}

	function status(v: ArtifactView): string | null {
		if (v.verdict) return null;
		if (v.state === 'dropped') return 'Not analysed';
		if (v.state === 'running') {
			const p = progress(v.id);
			return p !== null ? `Analysing ${Math.round(p * 100)}%` : 'Analysing';
		}
		if (v.state === 'pending') return 'Queued';
		return 'Stored';
	}
</script>

<div class="flex flex-col gap-1">
	<div class="flex flex-wrap items-baseline gap-x-2.5 gap-y-1">
		<h2 class="text-lg font-semibold leading-7 text-[var(--color-text-primary)]">Artifacts</h2>
		{#if downloadAllHref && views.length > 0}
			<a
				href={downloadAllHref}
				class="ml-auto inline-flex h-8 items-center gap-1.5 self-center rounded-lg border border-[var(--color-border)] px-3 text-[13px] font-medium text-[var(--color-text-primary)] transition-colors hover:bg-[var(--color-bg-tertiary)]"
			>
				Download all
			</a>
		{/if}
	</div>

	{#if error}
		<p class="pt-4 text-sm text-red-300">{error}</p>
	{:else if loading}
		<p class="pt-4 text-sm text-[var(--color-text-secondary)]">Loading artifacts…</p>
	{:else if !selected}
		{#if views.length === 0}
			<p class="pt-4 text-sm text-[var(--color-text-secondary)]">
				{runOpen
					? 'No files yet. Extracted files, captures and plugin outputs appear here as they land.'
					: 'No files were extracted, dropped or produced in this run.'}
			</p>
		{/if}
		{#each groups as g (g.key)}
			<div class="flex items-baseline gap-2 border-b border-[var(--color-border)]/60 pb-2 pt-5">
				<span class="text-xs font-semibold text-[var(--color-text-primary)]">{g.label}</span>
				<span class="text-xs text-[var(--color-text-secondary)]">{g.rows.length}</span>
				<span class="ml-auto text-xs text-[var(--color-text-secondary)]">{g.hint}</span>
			</div>
			<div class="report-list flex flex-col border-b border-[var(--color-border)]/35">
				{#each g.rows as v (v.id)}
					{@const st = status(v)}
					<a
						href={artifactHref(v.id)}
						class="grid min-h-14 grid-cols-[32px_minmax(0,1fr)_auto] items-center gap-3 py-2 transition-colors hover:bg-[var(--color-bg-tertiary)] md:grid-cols-[32px_minmax(0,1fr)_64px_150px_112px]
							{v.state === 'dropped' ? 'opacity-70' : ''}"
					>
						<FileIcon file={v} />
						<span class="flex min-w-0 flex-col gap-0.5">
							<span
								class="truncate text-[13px] font-medium text-[var(--color-text-primary)]"
								title={v.name}>{truncateMiddle(v.name)}</span
							>
							<span class="truncate text-xs text-[var(--color-text-secondary)]"
								>{v.type ? `${v.type} · ` : ''}{origin(v)}</span
							>
						</span>
						<span
							class="hidden text-right text-xs tabular-nums text-[var(--color-text-secondary)] md:block"
							>{formatBytes(v.sizeBytes)}</span
						>
						<span class="hidden min-w-0 md:block">
							{#if v.producedBy}<SourceChip
									variant="inline"
									source={pluginName(v.producedBy)}
								/>{/if}
						</span>
						<span class="flex min-w-0">
							{#if st}
								<span class="text-xs text-[var(--color-text-secondary)]">{st}</span>
							{:else}
								<VerdictPill
									classification={v.verdict?.classification ?? null}
									score={v.verdict?.score ?? null}
								/>
							{/if}
						</span>
					</a>
				{/each}
			</div>
		{/each}
	{:else}
		{@const v = selected}
		{@const report = reportHref(v)}
		<a
			href={listHref}
			class="mt-4 inline-flex items-center gap-1.5 self-start text-[13px] font-medium text-[var(--color-text-secondary)] transition-colors hover:text-[var(--color-text-primary)]"
		>
			<svg
				viewBox="0 0 24 24"
				fill="none"
				stroke="currentColor"
				stroke-width="2"
				stroke-linecap="round"
				stroke-linejoin="round"
				class="size-3.5"
				aria-hidden="true"><path d="m12 19-7-7 7-7M19 12H5" /></svg
			>
			All artifacts
		</a>
		<div class="flex flex-col gap-7 pt-6">
			<div class="flex flex-wrap items-center gap-4">
				<div class="flex min-w-0 items-center gap-3">
					<FileIcon file={v} size={48} />
					<div class="min-w-0">
						<h3 class="break-all text-xl font-semibold text-[var(--color-text-primary)]">
							{v.name}
						</h3>
						<div class="text-xs text-[var(--color-text-secondary)]">
							{v.type ?? 'Unknown type'} · {formatBytes(v.sizeBytes)}
						</div>
						{#if v.identification}
							<div class="text-xs text-[var(--color-text-secondary)]">
								Identified by {v.identification.decided_by} · {v.identification.detail}
							</div>
						{/if}
					</div>
				</div>
				<div class="ml-auto flex flex-wrap gap-2">
					{#if v.url && v.state !== 'dropped'}
						<a
							href={v.url}
							download={v.name}
							class="inline-flex h-8 items-center gap-1.5 rounded-lg border border-[var(--color-border)] px-3 text-[13px] font-medium text-[var(--color-text-primary)] transition-colors hover:bg-[var(--color-bg-tertiary)]"
							>Download</a
						>
					{/if}
					{#if report}
						<a
							href={report}
							class="inline-flex h-8 items-center gap-1.5 rounded-lg border border-[var(--color-border)] px-3 text-[13px] font-medium text-[var(--color-text-primary)] transition-colors hover:bg-[var(--color-bg-tertiary)]"
							>Open its report</a
						>
					{/if}
				</div>
			</div>

			<div
				class="flex flex-wrap items-center gap-x-10 gap-y-4 border-y border-[var(--color-border)]/60 py-4"
			>
				{#if v.verdict}
					<div class="flex items-center gap-3">
						<ScoreCircle
							score={v.verdict.score ?? null}
							classification={v.verdict.classification}
							size={40}
							showLabel={false}
						/>
						<div class="flex flex-col">
							<VerdictPill classification={v.verdict.classification} />
							<span class="mt-1 text-xs text-[var(--color-text-secondary)]"
								>Analysed as its own sample</span
							>
						</div>
					</div>
				{:else if v.state === 'dropped'}
					<div class="flex flex-col gap-0.5">
						<span class="text-[13px] font-semibold text-[var(--color-text-primary)]"
							>Not analysed</span
						>
						<span class="text-xs text-[var(--color-text-secondary)]"
							>{v.dropReason === 'discarded' && v.artifactRule !== null
								? `Discarded by artifact rule ${v.artifactRule + 1}`
								: (v.dropReason ?? 'Skipped by the file filter.')}</span
						>
					</div>
				{:else}
					<div class="flex flex-col gap-0.5">
						<span class="text-[13px] font-semibold text-[var(--color-text-primary)]"
							>{status(v)}</span
						>
						<span class="text-xs text-[var(--color-text-secondary)]"
							>{v.analyze
								? v.artifactRule !== null
									? `Analysed as a sample of its own (artifact rule ${v.artifactRule + 1})`
									: 'Analysed as a sample of its own'
								: v.artifactRule !== null
									? `Kept by artifact rule ${v.artifactRule + 1}; not run as a sample.`
									: 'Kept as evidence; not run as a sample.'}</span
						>
					</div>
				{/if}
				<div class="flex flex-wrap gap-x-8 gap-y-2 text-[13px]">
					{#if v.producedBy}
						<span class="flex flex-col gap-0.5">
							<span class="text-xs text-[var(--color-text-secondary)]">Produced by</span>
							<SourceChip variant="inline" source={pluginName(v.producedBy)} />
						</span>
					{/if}
					<span class="flex flex-col gap-0.5">
						<span class="text-xs text-[var(--color-text-secondary)]">Came from</span>
						<span class="text-[var(--color-text-primary)]"
							>{v.parentName ?? 'The submitted sample'}</span
						>
					</span>
				</div>
			</div>

			<div
				class="grid gap-8"
				style="grid-template-columns: repeat(auto-fit, minmax(min(100%, 300px), 1fr))"
			>
				<div class="flex min-w-0 flex-col gap-2.5">
					<span class="text-xs font-medium text-[var(--color-text-secondary)]">Preview</span>
					<ArtifactInlinePreview file={v} />
				</div>
				<div class="flex min-w-0 flex-col gap-2.5">
					<span class="text-xs font-medium text-[var(--color-text-secondary)]">Details</span>
					<dl class="grid grid-cols-[80px_minmax(0,1fr)] gap-x-3 gap-y-2.5 text-[13px] leading-5">
						<dt class="text-[var(--color-text-secondary)]">Location</dt>
						<dd class="min-w-0 break-all text-[var(--color-text-primary)]">{v.path}</dd>
						<dt class="text-[var(--color-text-secondary)]">Size</dt>
						<dd class="text-[var(--color-text-primary)]">{formatBytes(v.sizeBytes)}</dd>
						{#if v.sha256}
							<dt class="text-[var(--color-text-secondary)]">SHA256</dt>
							<dd class="flex min-w-0 items-center gap-1.5">
								<span class="min-w-0 break-all font-mono text-xs text-[var(--color-text-primary)]"
									>{v.sha256}</span
								>
								<CopyButton value={v.sha256} size="sm" />
							</dd>
						{/if}
					</dl>
				</div>
			</div>
		</div>
	{/if}
</div>
