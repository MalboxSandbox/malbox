<script lang="ts">
	import type { SampleInfo, TaskTree } from '#lib/api/types.ts';
	import { formatBytes } from '#lib/api/format.ts';
	import type { ScoreRow } from '#lib/report/model.ts';
	import { contextmenu } from '#lib/actions/contextmenu.ts';
	import IncompleteBadge from '#lib/components/ui/IncompleteBadge.svelte';
	import CopyButton from '#lib/components/ui/CopyButton.svelte';
	import RawFilesSection from '../RawFilesSection.svelte';
	import ReportSection from '../ReportSection.svelte';
	import VerdictPill from '../VerdictPill.svelte';

	/** The facts behind the report: the file, the run, how the score was built, and its raw files. */
	interface Props {
		sample: SampleInfo;
		/** `incomplete` marks the run's status. */
		runFacts: { label: string; value: string; incomplete?: boolean }[];
		scoreRows: ScoreRow[];
		/** Whether a report, or one source of it, is missing data, by its `pluginKey`. */
		isIncomplete: (key: string, source?: string) => boolean;
		/** The overall score; null when there is no verdict. */
		score: number | null;
		/** The run is still going and there is no verdict yet. */
		analyzing?: boolean;
		/** The run's raw files; null when they cannot be shown. */
		rawFiles: {
			tree: TaskTree | null;
			error: string | null;
			runOpen: boolean;
			pluginName: (name: string) => string;
		} | null;
	}
	let {
		sample,
		runFacts,
		scoreRows,
		isIncomplete,
		score,
		analyzing = false,
		rawFiles
	}: Props = $props();

	const fileFacts = $derived([
		{ label: 'Type', value: sample.file_type, copy: false },
		{ label: 'Size', value: formatBytes(sample.file_size), copy: false },
		{ label: 'MD5', value: sample.md5, copy: true, subtype: 'hash.md5' },
		{ label: 'SHA1', value: sample.sha1, copy: true, subtype: 'hash.sha1' },
		{ label: 'SHA256', value: sample.sha256, copy: true, subtype: 'hash.sha256' },
		{ label: 'SHA512', value: sample.sha512, copy: true, subtype: 'hash.sha512' },
		{ label: 'CRC32', value: sample.crc32, copy: true, subtype: 'crc32' },
		{ label: 'SSDEEP', value: sample.ssdeep, copy: true, subtype: 'hash.ssdeep' }
	]);
</script>

<div
	class="grid items-start gap-8"
	style="grid-template-columns: repeat(auto-fit, minmax(min(100%, 440px), 1fr))"
>
	<ReportSection id="det-file" title="File">
		<div class="report-list flex flex-col border-y border-[var(--color-border)]/60">
			{#each fileFacts as f (f.label)}
				<div
					class="grid min-h-10 grid-cols-[112px_minmax(0,1fr)_24px] items-center gap-3 text-[13px]"
				>
					<span class="text-[var(--color-text-secondary)]">{f.label}</span>
					<span
						class="truncate text-[var(--color-text-primary)]"
						title={f.value}
						use:contextmenu={f.copy
							? { type: 'hash', subtype: f.subtype, value: f.value }
							: { type: 'generic', value: f.value, metadata: { label: f.label } }}
						>{f.value || '—'}</span
					>
					<span
						>{#if f.copy && f.value}<CopyButton value={f.value} size="sm" />{/if}</span
					>
				</div>
			{/each}
		</div>
	</ReportSection>

	<ReportSection id="det-run" title="This run">
		<div class="report-list flex flex-col border-y border-[var(--color-border)]/60">
			{#each runFacts as f (f.label)}
				<div class="grid min-h-10 grid-cols-[112px_minmax(0,1fr)] items-center gap-3 text-[13px]">
					<span class="text-[var(--color-text-secondary)]">{f.label}</span>
					<span class="flex min-w-0 flex-wrap items-center gap-2 text-[var(--color-text-primary)]"
						>{f.value}{#if f.incomplete}<IncompleteBadge />{/if}</span
					>
				</div>
			{/each}
		</div>
	</ReportSection>

	{#if scoreRows.length > 0}
		<ReportSection
			id="det-score"
			title="Score breakdown"
			meta={score !== null
				? `Overall ${score} of 100`
				: analyzing
					? 'Score comes when the run finishes'
					: 'No overall score'}
		>
			<div class="report-list flex flex-col border-y border-[var(--color-border)]/60">
				{#each scoreRows as r (r.key)}
					<div class="grid min-h-10 grid-cols-[minmax(0,1fr)_auto] items-center gap-3 text-[13px]">
						<span class="truncate text-[var(--color-text-primary)]">{r.source}</span>
						<VerdictPill
							classification={r.classification}
							score={r.score}
							label={r.failed ? 'No result' : undefined}
							incomplete={isIncomplete(r.key)}
						/>
					</div>
					{#each r.sources as s (s.id)}
						<div
							class="grid min-h-8 grid-cols-[minmax(0,1fr)_auto] items-center gap-3 pl-5 text-xs"
						>
							<span class="flex min-w-0 items-center gap-2 text-[var(--color-text-secondary)]">
								<span class="text-[var(--color-text-secondary)]/50" aria-hidden="true">└</span>
								<span class="truncate">{s.label}</span>
							</span>
							<VerdictPill
								classification={s.classification}
								score={s.score}
								label={s.failed ? 'Failed' : undefined}
								incomplete={isIncomplete(r.key, s.id)}
							/>
						</div>
					{/each}
				{/each}
			</div>
		</ReportSection>
	{/if}

	{#if rawFiles}
		<RawFilesSection {...rawFiles} />
	{/if}
</div>
