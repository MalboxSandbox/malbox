<script lang="ts">
	import { formatBytes } from '#lib/api/format.ts';
	import {
		notableIndicators,
		shortenHashes,
		typeLabel,
		type ArtifactHighlights,
		type ArtifactKind,
		type Placement
	} from '#lib/artifacts/browse.ts';
	import type { ArtifactView } from '#lib/artifacts/view.ts';
	import { kindLabel } from '#lib/indicators/kinds.ts';
	import { cancelLabel, dropLabel } from '#lib/jobs/outcomes.ts';
	import { ICONS } from '#lib/report/findings/icons.ts';
	import { relatedSamplesHref } from '#lib/search/query.ts';
	import Copy from '../findings/Copy.svelte';
	import StrokeIcon from '../processes/StrokeIcon.svelte';
	import SourceChip from '../SourceChip.svelte';
	import VerdictPill from '../VerdictPill.svelte';
	import { previewKind } from '../artifact';
	import ArtifactInlinePreview from './ArtifactInlinePreview.svelte';
	import KindTile from './KindTile.svelte';

	/** The file picked in the Artifacts tab: a preview, what to do with it, and what is known. */
	interface Props {
		file: ArtifactView;
		kind: ArtifactKind;
		place: Placement;
		/** What the file's own report found; undefined while it loads or when it has none. */
		highlights: ArtifactHighlights | undefined;
		/** Pixel size of an image, once its thumbnail has loaded. */
		dimensions: string | null;
		/** One line on where the file is in its analysis, or null once it has a verdict. */
		status: string | null;
		/** Some of the file's analysis is missing. */
		incomplete: boolean;
		reportHref: string | null;
		closeHref: string;
		/** Neighbours among the images of the same folder, for an image. */
		siblings: { prev: string; next: string; position: string } | null;
		pluginName: (name: string) => string;
	}
	let {
		file,
		kind,
		place,
		highlights,
		dimensions,
		status,
		incomplete,
		reportHref,
		closeHref,
		siblings,
		pluginName
	}: Props = $props();

	const PREV = 'm15 18-6-6 6-6';
	const MAX = 'M15 3h6v6M21 3l-7 7M3 21l7-7M9 21H3v-6';
	const NAV = {
		'data-sveltekit-replacestate': '',
		'data-sveltekit-reset': 'false'
	};

	const preview = $derived(file.url ? previewKind(file.path, file.format) : 'none');
	const ttps = $derived.by(() => {
		// eslint-disable-next-line svelte/prefer-svelte-reactivity -- local computation variable
		const seen = new Map<string, string>();
		for (const t of highlights?.ttps ?? []) if (!seen.has(t.id)) seen.set(t.id, t.name);
		return [...seen];
	});
	/** Indicators of the file, by kind, a few of each. */
	const found = $derived.by(() => {
		// eslint-disable-next-line svelte/prefer-svelte-reactivity -- local computation variable
		const byKind = new Map<string, string[]>();
		// A value shown under its most specific kind (a PDB path) is not repeated under a broader one.
		// eslint-disable-next-line svelte/prefer-svelte-reactivity -- local computation variable
		const seen = new Set<string>();
		const order = (k: string) => (FIRST.includes(k) ? FIRST.indexOf(k) : FIRST.length);
		const list = [...notableIndicators(highlights)].sort((a, b) => order(a.kind) - order(b.kind));
		for (const i of list) {
			if (seen.has(i.value)) continue;
			seen.add(i.value);
			byKind.set(i.kind, [...(byKind.get(i.kind) ?? []), i.value]);
		}
		return [...byKind].map(([k, values]) => ({ kind: k, label: label(k), values }));
	});
	/** Kinds that say more than the kinds a value would otherwise fall under, first. */
	const FIRST = [
		'detection.av_label',
		'detection.yara_rule',
		'detection.signature',
		'file.pe.pdb_path',
		'network.url'
	];
	const TTP_SHOWN = 6;
	const VALUES_SHOWN = 4;

	function label(kind: string): string {
		const words = kindLabel(kind);
		const special: Record<string, string> = {
			'file.pe.pdb_path': 'PDB path',
			'network.url': 'URLs',
			'network.domain': 'Domains',
			'network.ipv4': 'IP addresses',
			'network.ipv6': 'IP addresses',
			'host.file_path': 'File paths',
			'detection.av_label': 'Antivirus',
			'detection.yara_rule': 'YARA rules',
			'detection.signature': 'Signatures'
		};
		return special[kind] ?? words.charAt(0).toUpperCase() + words.slice(1);
	}
</script>

<div class="details">
	<div class="top">
		<KindTile {kind} hit={file.verdict?.classification === 'malicious'} />
		<h3 class="title">{place.name}</h3>
		<a href={closeHref} class="tool shut" aria-label="Close" title="Close" {...NAV}
			><StrokeIcon path={ICONS.close} size={15} /></a
		>
	</div>

	<div class="actions">
		{#if file.url && file.state !== 'dropped'}
			<a class="btn" href={file.url} download={file.name}
				><StrokeIcon path={ICONS.download} size={13} />Download</a
			>
		{/if}
		{#if reportHref}
			<a class="btn" href={reportHref}
				><StrokeIcon path={ICONS.external} size={13} />Open its report</a
			>
		{/if}
		{#if file.sha256}
			<a
				class="btn square"
				href={relatedSamplesHref('hash.sha256', file.sha256)}
				aria-label="Find in other samples"
				title="Find in other samples"><StrokeIcon path={ICONS.search} size={14} /></a
			>
		{/if}
	</div>

	{#if preview === 'image' && file.url}
		<div class="preview">
			<div class="stage">
				<img src={file.url} alt={place.name} />
			</div>
			{#if siblings}
				<div class="nav">
					<a
						href={siblings.prev}
						class="tool"
						aria-label="Previous image"
						title="Previous image"
						{...NAV}><StrokeIcon path={PREV} size={15} /></a
					>
					<span>{siblings.position}</span>
					<a href={siblings.next} class="tool" aria-label="Next image" title="Next image" {...NAV}
						><StrokeIcon path={ICONS.chevron} size={15} /></a
					>
					<a
						href={file.url}
						target="_blank"
						rel="noopener noreferrer"
						class="tool far"
						aria-label="Open full size"
						title="Open full size"><StrokeIcon path={MAX} size={14} /></a
					>
				</div>
			{/if}
		</div>
	{:else if preview !== 'none'}
		<div class="preview">
			<ArtifactInlinePreview {file} />
		</div>
	{/if}

	<dl class="pairs">
		<dt>Type</dt>
		<dd>
			{kind === 'packed' ? 'Compressed .NET library (Costura)' : typeLabel(file.type, file.name)}
		</dd>
		<dt>Size</dt>
		<dd>
			{formatBytes(file.sizeBytes)}{#if file.sizeBytes >= 1024}<span class="faint">
					&nbsp;({file.sizeBytes.toLocaleString('en-US')} bytes)</span
				>{/if}
		</dd>
		{#if dimensions}
			<dt>Dimensions</dt>
			<dd>{dimensions} px</dd>
		{/if}
		<dt>Verdict</dt>
		<dd>
			{#if file.verdict?.classification}
				<VerdictPill
					classification={file.verdict.classification}
					score={file.verdict.score ?? null}
					{incomplete}
				/>
			{:else if status}
				{status}
				{#if file.state === 'dropped'}
					<div class="faint">
						{file.dropReason === 'discarded' && file.artifactRule !== null
							? `Discarded by artifact rule ${file.artifactRule + 1}`
							: file.dropReason
								? dropLabel(file.dropReason)
								: 'Skipped by the file filter'}
					</div>
				{:else if file.state === 'canceled'}
					{#if file.canceledBy}<div class="faint">{cancelLabel(file.canceledBy)}</div>{/if}
				{/if}
			{:else}
				—
			{/if}
		</dd>
		{#if ttps.length}
			<dt>ATT&amp;CK</dt>
			<dd>
				{#each ttps.slice(0, TTP_SHOWN) as [id, name] (id)}
					<div class="line"><span class="words">{name}</span><span class="small">{id}</span></div>
				{/each}
				{#if ttps.length > TTP_SHOWN}
					<div class="line faint">{ttps.length - TTP_SHOWN} more in its report</div>
				{/if}
			</dd>
		{/if}
		{#each found as f (f.kind)}
			<dt>{f.label}</dt>
			<dd>
				{#each f.values.slice(0, VALUES_SHOWN) as value (value)}
					<div class="line"><span class="words value">{value}</span></div>
				{/each}
				{#if f.values.length > VALUES_SHOWN}
					<div class="line faint">{f.values.length - VALUES_SHOWN} more in its report</div>
				{/if}
			</dd>
		{/each}
		{#if kind === 'packed'}
			<dt>Unpacked</dt>
			<dd>No<span class="faint">, the run keeps it as it was stored</span></dd>
		{/if}
		{#if file.producedBy}
			<dt>Found by</dt>
			<dd><SourceChip variant="inline" source={pluginName(file.producedBy)} /></dd>
		{/if}
		<dt>Came from</dt>
		<dd class="value" title={file.parentName ?? undefined}>
			{file.parentName ? shortenHashes(file.parentName) : 'The submitted sample'}
		</dd>
		<dt>Found at</dt>
		<dd class="value">{file.path}</dd>
		{#if file.sha256}
			<dt>SHA256</dt>
			<dd class="line">
				<span class="words value">{file.sha256}</span>
				<Copy class="tool copy" label="Copy SHA256" text={file.sha256} size={13} />
			</dd>
		{/if}
		{#if file.identification}
			<dt>Identified</dt>
			<dd class="value">
				{file.identification.decided_by}<span class="faint"> · {file.identification.detail}</span>
			</dd>
		{/if}
	</dl>
</div>

<style>
	.details {
		padding: 16px;
	}
	.top {
		display: flex;
		align-items: center;
		gap: 10px;
	}
	/* One level below the view's h2 (globals.css heading-3). */
	.title {
		min-width: 0;
		font-size: 15px;
		line-height: 22px;
		font-weight: 600;
		overflow-wrap: anywhere;
	}
	.shut {
		margin-left: auto;
		margin-right: -8px;
	}
	.actions {
		display: flex;
		flex-wrap: wrap;
		gap: 8px;
		margin: 14px 0 16px;
	}
	.actions .square {
		width: 32px;
		padding: 0;
	}
	.preview {
		margin-bottom: 16px;
	}
	.stage {
		display: flex;
		align-items: center;
		justify-content: center;
		height: 220px;
		padding: 16px;
		border-radius: 10px;
		background-color: var(--color-bg-secondary);
		background-image: conic-gradient(
			var(--color-bg-tertiary) 25%,
			transparent 0 50%,
			var(--color-bg-tertiary) 0 75%,
			transparent 0
		);
		background-size: 16px 16px;
	}
	.stage img {
		max-width: 100%;
		max-height: 100%;
		min-width: min(128px, 100%);
		object-fit: contain;
		image-rendering: auto;
	}
	.nav {
		display: flex;
		align-items: center;
		gap: 4px;
		margin-top: 6px;
		font-size: 12px;
		color: var(--color-text-secondary);
		font-variant-numeric: tabular-nums;
	}
	.far {
		margin-left: auto;
	}
	.pairs {
		display: grid;
		grid-template-columns: 84px minmax(0, 1fr);
		gap: 10px 12px;
		margin: 0;
	}
	dt {
		color: var(--color-text-secondary);
	}
	dd {
		min-width: 0;
		margin: 0;
	}
	.value {
		overflow-wrap: anywhere;
	}
	.faint {
		color: var(--color-text-secondary);
	}
	.line {
		display: flex;
		align-items: flex-start;
		gap: 10px;
	}
	.line + .line {
		margin-top: 4px;
	}
	.words {
		flex: 1;
		min-width: 0;
	}
	.small {
		flex-shrink: 0;
		font-size: 12px;
		color: var(--color-text-secondary);
		font-variant-numeric: tabular-nums;
	}
	.details :global(.copy) {
		width: 22px;
		height: 20px;
		margin-right: -4px;
		border-radius: 6px;
	}
</style>
