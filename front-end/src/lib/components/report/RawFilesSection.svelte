<script lang="ts">
	import { untrack } from 'svelte';
	import { DownloadIcon } from '@lucide/svelte';
	import type { TaskTree } from '#lib/api/types.ts';
	import { formatBytes } from '#lib/api/format.ts';
	import { JobLogsLoader } from '#lib/report/jobLogs.svelte.ts';
	import { foldFiles, logFiles, telemetryFiles, type RawFile } from '#lib/report/rawFiles.ts';
	import { auth } from '#lib/stores/auth.svelte.ts';
	import ArtifactPreview from './ArtifactPreview.svelte';
	import FileIcon from './FileIcon.svelte';
	import ReportSection from './ReportSection.svelte';
	import { previewKind } from './artifact.ts';

	/**
	 * The run's raw files to download: what its collectors recorded, and the
	 * logs its jobs stored. A log's name opens it; telemetry only downloads.
	 */
	interface Props {
		/** The run's tree; null while it loads. */
		tree: TaskTree | null;
		/** Why the tree could not be loaded. */
		error: string | null;
		/** The run is still going. */
		runOpen: boolean;
		pluginName: (name: string) => string;
	}
	let { tree, error, runOpen, pluginName }: Props = $props();

	const loader = new JobLogsLoader();
	const canReadLogs = $derived(auth.can('log:read'));
	$effect(() => {
		const t = tree;
		if (t && canReadLogs) untrack(() => void loader.load(t));
	});

	const telemetry = $derived(tree ? telemetryFiles(tree, pluginName) : []);
	const logs = $derived(tree && canReadLogs ? logFiles(tree, loader.logs, pluginName) : []);
	const groups = $derived(
		[
			{ label: 'Telemetry', files: telemetry },
			{ label: 'Logs', files: logs }
		].filter((g) => g.files.length > 0)
	);
	const files = $derived([...telemetry, ...logs]);
	const total = $derived(files.reduce((n, f) => n + f.link.size_bytes, 0));
	const loading = $derived(tree === null || loader.loading);
	const detonating = $derived(
		tree?.jobs.some(
			(j) => j.kind === 'detonation' && ['blocked', 'ready', 'running'].includes(j.state)
		) ?? false
	);

	/** Labels of the lists shown in full. */
	let unfolded = $state<string[]>([]);
	let preview = $state<RawFile | null>(null);
	let downloading = $state(false);

	const opens = (f: RawFile) =>
		f.kind === 'log' && previewKind(f.link.result_name, f.link.format) !== 'none';

	/** Starts every download in turn; browsers drop ones started at the same moment. */
	async function downloadAll() {
		downloading = true;
		for (const f of files) {
			const a = document.createElement('a');
			a.href = f.link.url;
			a.download = '';
			a.click();
			await new Promise((done) => setTimeout(done, 300));
		}
		downloading = false;
	}

	const NOTE = 'py-3 text-[13px] leading-5 text-[var(--color-text-secondary)]';
	const FOCUS = 'focus-visible:outline-2 focus-visible:outline-[var(--color-accent)]';
</script>

<ReportSection
	id="det-logs"
	title="Logs and telemetry"
	meta={files.length ? formatBytes(total) : null}
>
	{#snippet actions()}
		{#if files.length > 1}
			<button
				type="button"
				onclick={downloadAll}
				disabled={downloading}
				class="-my-0.5 inline-flex h-8 items-center gap-1.5 whitespace-nowrap rounded-lg border border-[var(--color-border)] px-3 text-[13px] font-medium text-[var(--color-text-primary)] transition-colors hover:bg-[var(--color-bg-tertiary)] disabled:opacity-50 {FOCUS}"
			>
				<DownloadIcon class="size-3.5" aria-hidden="true" />
				Download all
			</button>
		{/if}
	{/snippet}
	<div class="raw-files border-y border-[var(--color-border)]/60">
		{#each groups as g (g.label)}
			{@const shown = foldFiles(g.files, unfolded.includes(g.label))}
			<h3
				class="flex h-10 items-center gap-2 text-xs font-semibold text-[var(--color-text-primary)]"
			>
				{g.label}
				<span class="font-normal text-[var(--color-text-secondary)]">{g.files.length}</span>
			</h3>
			<ul class="report-list border-t border-[var(--color-border)]/60">
				{#each shown as f (f.key)}
					<li class="raw-file">
						<span class="raw-icon">
							<FileIcon
								file={{
									tag: f.tag,
									type: null,
									relation: f.kind === 'telemetry' ? 'telemetry' : null,
									group: f.kind === 'telemetry' ? 'capture' : 'output'
								}}
								size={24}
							/>
						</span>
						<span
							class="flex min-w-0 items-center gap-2 font-medium text-[var(--color-text-primary)]"
						>
							{#if opens(f)}
								<button
									type="button"
									title={f.name}
									onclick={() => (preview = f)}
									class="truncate text-left transition-colors hover:text-[#8b9cfc] {FOCUS}"
									>{f.name}</button
								>
							{:else}
								<span class="truncate" title={f.name}>{f.name}</span>
							{/if}
							{#if f.truncated}
								<span
									class="shrink-0 rounded-md bg-[var(--color-bg-card)] px-1.5 text-xs font-normal leading-5 text-[var(--color-text-secondary)]"
									title="A size limit cut this file short">Cut short</span
								>
							{/if}
						</span>
						<span class="raw-source truncate" title={f.source}>{f.source}</span>
						<span class="raw-size tabular-nums">{formatBytes(f.link.size_bytes)}</span>
						<a
							href={f.link.url}
							download
							aria-label="Download {f.name} from {f.source}"
							title="Download"
							class="raw-download flex size-7 items-center justify-center rounded-md text-[var(--color-text-secondary)] transition-colors hover:bg-[var(--color-bg-card)] hover:text-[var(--color-text-primary)] {FOCUS}"
						>
							<DownloadIcon class="size-3.5" aria-hidden="true" />
						</a>
					</li>
				{/each}
			</ul>
			{#if shown.length < g.files.length}
				<button
					type="button"
					onclick={() => unfolded.push(g.label)}
					class="flex h-10 w-full items-center border-t border-[var(--color-border)]/60 text-[13px] text-[var(--color-text-secondary)] transition-colors hover:text-[var(--color-text-primary)] {FOCUS}"
					>Show {g.files.length - shown.length} more</button
				>
			{/if}
		{/each}
		{#if error && !tree}
			<p class={NOTE}>{error}</p>
		{:else if loader.failed}
			<p class="{NOTE} flex items-center gap-2">
				Logs could not be loaded.
				<button
					type="button"
					onclick={() => tree && loader.retry(tree)}
					class="font-medium text-[var(--color-text-primary)] hover:underline {FOCUS}">Retry</button
				>
			</p>
		{:else if files.length === 0}
			<p class={NOTE}>
				{#if loading}
					Loading…
				{:else if detonating}
					Available when the detonation finishes.
				{:else if runOpen}
					Nothing stored yet.
				{:else}
					Nothing was stored for this run.
				{/if}
			</p>
		{/if}
	</div>
</ReportSection>

<ArtifactPreview
	artifact={preview?.link ?? null}
	source={preview?.source}
	onclose={() => (preview = null)}
/>

<style>
	.raw-files {
		container-type: inline-size;
	}
	.raw-files > * + h3 {
		border-top: 1px solid color-mix(in srgb, var(--color-border) 60%, transparent);
	}
	.raw-file {
		display: grid;
		grid-template-columns: 24px minmax(0, 1fr) 164px 64px 28px;
		align-items: center;
		column-gap: 12px;
		min-height: 40px;
		font-size: 13px;
	}
	.raw-source,
	.raw-size {
		font-size: 12px;
		color: var(--color-text-secondary);
	}
	.raw-size {
		text-align: right;
		white-space: nowrap;
	}
	/* Narrow: the plugin moves under the name. */
	@container (max-width: 460px) {
		.raw-file {
			grid-template-columns: 24px minmax(0, 1fr) auto 28px;
			padding-block: 8px;
		}
		.raw-icon,
		.raw-size,
		.raw-download {
			grid-row: 1 / 3;
		}
		.raw-source {
			grid-column: 2;
			grid-row: 2;
			line-height: 16px;
		}
		.raw-size {
			grid-column: 3;
		}
		.raw-download {
			grid-column: 4;
		}
	}
</style>
