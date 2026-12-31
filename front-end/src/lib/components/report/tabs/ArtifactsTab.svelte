<script lang="ts">
	import { SvelteMap, SvelteSet } from 'svelte/reactivity';
	import { formatBytes } from '#lib/api/format.ts';
	import {
		KINDS,
		SORTS,
		compare,
		folderAnchor,
		haystack,
		highlight,
		imageFolders,
		kindAnchor,
		kindOf,
		placements,
		summaryLine,
		type ArtifactHighlights,
		type ArtifactKind,
		type ArtifactSort
	} from '#lib/artifacts/browse.ts';
	import type { ArtifactView } from '#lib/artifacts/view.ts';
	import { ICONS } from '#lib/report/findings/icons.ts';
	import StrokeIcon from '../processes/StrokeIcon.svelte';
	import FindBar from '../FindBar.svelte';
	import TabHeader from '../TabHeader.svelte';
	import VerdictPill from '../VerdictPill.svelte';
	import ArtifactDetails from '../artifacts/ArtifactDetails.svelte';
	import KindTile from '../artifacts/KindTile.svelte';

	/**
	 * The run's files, grouped by kind with the telling ones first, to find,
	 * sort and preview. The picked file (from the list or the sidebar) shows
	 * beside the list.
	 */
	interface Props {
		views: ArtifactView[];
		selected: ArtifactView | null;
		loading: boolean;
		error: string | null;
		runOpen: boolean;
		/** Files some of whose analysis is missing. */
		incomplete: ReadonlySet<number>;
		/** Live completion (0–1) of a file still under analysis. */
		progress: (id: number) => number | null;
		artifactHref: (id: number) => string;
		listHref: string;
		/** Report page of a file analysed as a sample of its own. */
		reportHref: (v: ArtifactView) => string | null;
		/** Readable name of the plugin that made a file. */
		pluginName: (name: string) => string;
		/** What a file's own report found; null when it has no report. */
		loadHighlights?: (id: number) => Promise<ArtifactHighlights | null>;
		downloadAllHref: string | null;
	}
	let {
		views,
		selected,
		loading,
		error,
		runOpen,
		incomplete,
		progress,
		artifactHref,
		listHref,
		reportHref,
		pluginName,
		loadHighlights,
		downloadAllHref
	}: Props = $props();

	const GRID =
		'M4 3h5a1 1 0 0 1 1 1v5a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1zM15 3h5a1 1 0 0 1 1 1v5a1 1 0 0 1-1 1h-5a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1zM15 14h5a1 1 0 0 1 1 1v5a1 1 0 0 1-1 1h-5a1 1 0 0 1-1-1v-5a1 1 0 0 1 1-1zM4 14h5a1 1 0 0 1 1 1v5a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1v-5a1 1 0 0 1 1-1z';
	const LIST = 'M3 5h.01M3 12h.01M3 19h.01M8 5h13M8 12h13M8 19h13';
	const NAV = {
		'data-sveltekit-replacestate': '',
		'data-sveltekit-reset': 'false'
	};
	/** Rows and thumbnails shown in a group before "Show more", when nothing narrows the list. */
	const ROWS_SHOWN: Partial<Record<ArtifactKind, number>> = { packed: 4 };
	const ROWS_DEFAULT = 8;
	const THUMBS_SHOWN = 12;
	/** Files whose reports are read for the line under their name. */
	const READ_KINDS = new Set<ArtifactKind>(['exe', 'code', 'document']);
	const READ_MAX = 24;

	let query = $state('');
	let kind = $state<ArtifactKind | ''>('');
	let sort = $state<ArtifactSort>('notable');
	let view = $state<'list' | 'grid'>('list');
	const more = new SvelteSet<string>();
	const highlights = new SvelteMap<number, ArtifactHighlights>();
	const dims = new SvelteMap<number, string>();
	// eslint-disable-next-line svelte/prefer-svelte-reactivity -- bookkeeping, never rendered
	const asked = new Set<number>();

	const place = $derived(placements(views));
	const kinds = $derived(new Map(views.map((v) => [v.id, kindOf(v)])));
	const nameOf = (v: ArtifactView) => place.get(v.id)?.name ?? v.name;
	const q = $derived(query.trim().toLowerCase());
	const matched = $derived(
		q ? views.filter((v) => haystack(v, place.get(v.id)).includes(q)) : views
	);
	const shown = $derived(kind ? matched.filter((v) => kinds.get(v.id) === kind) : matched);
	const narrowed = $derived(q !== '' || kind !== '');

	const chips = $derived(
		KINDS.map((k) => ({
			...k,
			count: matched.filter((v) => kinds.get(v.id) === k.id).length
		})).filter((k) => views.some((v) => kinds.get(v.id) === k.id))
	);

	interface Folder {
		key: string;
		label: string;
		files: ArtifactView[];
	}
	interface Group {
		kind: ArtifactKind;
		label: string;
		files: ArtifactView[];
		folders: Folder[];
	}
	const groups = $derived.by<Group[]>(() => {
		const order = compare(sort, nameOf, (id) => highlights.get(id));
		const out: Group[] = [];
		for (const k of KINDS) {
			const files = shown.filter((v) => kinds.get(v.id) === k.id).sort(order);
			if (!files.length) continue;
			const folders: Folder[] = [];
			if (k.id === 'image') {
				const found = imageFolders(files, place);
				const many = found.length > 1;
				for (const { key, files: list } of found) {
					folders.push({ key, label: many ? key || 'Other images' : '', files: list });
				}
			}
			out.push({ kind: k.id, label: k.label, files, folders });
		}
		return out;
	});

	/** The images of the picked image's folder, for previous and next. */
	const siblings = $derived.by(() => {
		if (!selected || kinds.get(selected.id) !== 'image') return null;
		const folder = groups
			.find((g) => g.kind === 'image')
			?.folders.find((f) => f.files.some((v) => v.id === selected.id));
		const list = folder?.files ?? [selected];
		if (list.length < 2) return null;
		const at = list.findIndex((v) => v.id === selected.id);
		const name = place.get(selected.id)?.folder.split('.').pop();
		return {
			prev: artifactHref(list[(at - 1 + list.length) % list.length].id),
			next: artifactHref(list[(at + 1) % list.length].id),
			position: `${at + 1} of ${list.length}${name ? ` in ${name}` : ''}`
		};
	});

	// Read the reports of the files worth a summary line, and of the picked one.
	$effect(() => {
		if (!loadHighlights) return;
		const want = views
			.filter((v) => READ_KINDS.has(kinds.get(v.id)!) && v.analyze)
			.slice(0, READ_MAX);
		if (selected) want.push(selected);
		for (const v of want) {
			if (asked.has(v.id) || !v.analyze || v.state !== 'done') continue;
			asked.add(v.id);
			loadHighlights(v.id)
				.then((h) => {
					if (h) highlights.set(v.id, h);
				})
				.catch(() => asked.delete(v.id));
		}
	});

	function status(v: ArtifactView): string | null {
		if (v.verdict?.classification) return null;
		if (v.state === 'dropped') return 'Not analysed';
		if (v.state === 'canceled') return 'Canceled';
		if (v.state === 'running') {
			const p = progress(v.id);
			return p !== null ? `Analysing ${Math.round(p * 100)}%` : 'Analysing';
		}
		if (v.state === 'pending') return 'Queued';
		return null;
	}

	function limit(key: string, list: ArtifactView[], cap: number): ArtifactView[] {
		return narrowed || more.has(key) ? list : list.slice(0, cap);
	}
	function toggle(key: string) {
		if (more.has(key)) more.delete(key);
		else more.add(key);
	}
	const hrefOf = (v: ArtifactView) => (selected?.id === v.id ? listHref : artifactHref(v.id));
	const extOf = (name: string) => {
		const dot = name.lastIndexOf('.');
		return dot > 0 && name.length - dot <= 6 ? name.slice(dot + 1).toUpperCase() : '';
	};
	function measured(v: ArtifactView, e: Event) {
		const img = e.currentTarget as HTMLImageElement;
		if (img.naturalWidth) dims.set(v.id, `${img.naturalWidth} × ${img.naturalHeight}`);
	}
</script>

{#snippet name(v: ArtifactView)}
	{@const [a, m, b] = highlight(nameOf(v), query)}
	<span class="nm" title={v.path}
		>{a}{#if m}<mark>{m}</mark>{/if}{b}</span
	>
{/snippet}

{#snippet more_button(key: string, total: number, cap: number)}
	{#if !narrowed && total > cap}
		<button type="button" class="more" onclick={() => toggle(key)}
			>{more.has(key) ? 'Show fewer' : `Show ${total - cap} more`}</button
		>
	{/if}
{/snippet}

{#snippet thumb(v: ArtifactView)}
	{@const [a, m, b] = highlight(nameOf(v), query)}
	<a
		href={hrefOf(v)}
		class="th"
		class:on={selected?.id === v.id}
		title={v.path}
		aria-current={selected?.id === v.id ? 'true' : undefined}
		{...NAV}
	>
		<span class="pic">
			{#if v.url}
				<img src={v.url} alt="" loading="lazy" decoding="async" onload={(e) => measured(v, e)} />
			{:else}
				<KindTile kind="image" size={24} />
			{/if}
		</span>
		<span class="cap"
			>{a}{#if m}<mark>{m}</mark>{/if}{b}</span
		>
	</a>
{/snippet}

{#snippet downloadAll()}
	<a
		href={downloadAllHref}
		class="inline-flex h-8 items-center gap-1.5 rounded-lg border border-[var(--color-border)] px-3 text-xs font-medium text-[var(--color-text-primary)] transition-colors hover:bg-[var(--color-bg-tertiary)]"
	>
		<StrokeIcon path={ICONS.download} size={13} />Download all
	</a>
{/snippet}

{#snippet viewToggle()}
	<div class="segs" role="group" aria-label="View">
		<button
			type="button"
			class="seg"
			class:on={view === 'list'}
			aria-pressed={view === 'list'}
			aria-label="List"
			title="List"
			onclick={() => (view = 'list')}><StrokeIcon path={LIST} size={15} /></button
		>
		<button
			type="button"
			class="seg"
			class:on={view === 'grid'}
			aria-pressed={view === 'grid'}
			aria-label="Grid"
			title="Grid"
			onclick={() => (view = 'grid')}><StrokeIcon path={GRID} size={15} /></button
		>
	</div>
{/snippet}

<div class="flex flex-col gap-3">
	<TabHeader actions={downloadAllHref && views.length > 0 ? downloadAll : undefined} />

	{#if error}
		<p class="pt-4 text-sm text-red-300">{error}</p>
	{:else if loading}
		<p class="pt-4 text-sm text-[var(--color-text-secondary)]">Loading artifacts…</p>
	{:else if views.length === 0}
		<p class="pt-4 text-sm text-[var(--color-text-secondary)]">
			{runOpen
				? 'No files yet. Extracted files, captures and plugin outputs appear here as they land.'
				: 'No files were extracted, dropped or produced in this run.'}
		</p>
	{:else}
		<div class="artifacts">
			<FindBar
				bind:query
				placeholder="Find by name, type or SHA256"
				label="Find artifacts"
				total={matched.length}
				chips={chips.map((c) => ({ id: c.id, label: c.short, count: c.count }))}
				bind:chip={kind}
				sorts={SORTS}
				bind:sort
				tools={viewToggle}
			/>

			<div class="body" class:split={selected}>
				<div class="main">
					{#if shown.length === 0}
						<div class="none">
							<span>No files match{q ? ` “${query.trim()}”` : ''}.</span>
							<button
								type="button"
								class="btn"
								onclick={() => {
									query = '';
									kind = '';
								}}>Clear filters</button
							>
						</div>
					{/if}
					{#each groups as g (g.kind)}
						<div class="gh" id="section-{kindAnchor(g.kind)}">
							{g.label}<span>{g.files.length}</span>
						</div>
						{#if view === 'grid'}
							<div class="cards">
								{#each g.files as v (v.id)}
									{@const k = kinds.get(v.id)!}
									<a
										href={hrefOf(v)}
										class="card"
										class:on={selected?.id === v.id}
										aria-current={selected?.id === v.id ? 'true' : undefined}
										{...NAV}
									>
										<span class="face">
											{#if k === 'image' && v.url}
												<img
													src={v.url}
													alt=""
													loading="lazy"
													decoding="async"
													onload={(e) => measured(v, e)}
												/>
											{:else}
												<KindTile
													kind={k}
													hit={v.verdict?.classification === 'malicious'}
													size={40}
												/>
												<span class="ext">{extOf(nameOf(v))}</span>
											{/if}
										</span>
										<span class="meta">
											{@render name(v)}
											<span class="sub"
												>{formatBytes(v.sizeBytes)}{dims.get(v.id)
													? ` · ${dims.get(v.id)}`
													: ''}</span
											>
										</span>
									</a>
								{/each}
							</div>
						{:else if g.kind === 'image'}
							{#each g.folders as f (f.key)}
								{#if f.label}
									<div class="sh" id="section-{folderAnchor(f.key)}">
										<b>{f.label}</b>{f.files.length}
									</div>
								{/if}
								<div class="thumbs">
									{#each limit(`img:${f.key}`, f.files, kind === 'image' ? Infinity : THUMBS_SHOWN) as v (v.id)}
										{@render thumb(v)}
									{/each}
								</div>
								{@render more_button(
									`img:${f.key}`,
									f.files.length,
									kind === 'image' ? Infinity : THUMBS_SHOWN
								)}
							{/each}
						{:else}
							{@const cap = kind === g.kind ? Infinity : (ROWS_SHOWN[g.kind] ?? ROWS_DEFAULT)}
							{#each limit(g.kind, g.files, cap) as v (v.id)}
								{@const st = status(v)}
								<a
									href={hrefOf(v)}
									class="row"
									class:on={selected?.id === v.id}
									class:dim={v.state === 'dropped'}
									aria-current={selected?.id === v.id ? 'true' : undefined}
									{...NAV}
								>
									<KindTile kind={g.kind} hit={v.verdict?.classification === 'malicious'} />
									<span class="tx">
										{@render name(v)}
										<span class="sub">{summaryLine(v, g.kind, highlights.get(v.id))}</span>
									</span>
									<span class="state">
										{#if v.verdict?.classification}
											<VerdictPill
												classification={v.verdict.classification}
												score={v.verdict.score ?? null}
												incomplete={incomplete.has(v.id)}
											/>
										{:else if st}
											{st}
										{/if}
									</span>
									<span class="sz">{formatBytes(v.sizeBytes)}</span>
								</a>
							{/each}
							{@render more_button(g.kind, g.files.length, cap)}
						{/if}
					{/each}
				</div>
				{#if selected}
					{@const k = kinds.get(selected.id) ?? kindOf(selected)}
					<aside aria-label="Details">
						{#key selected.id}
							<ArtifactDetails
								file={selected}
								kind={k}
								place={place.get(selected.id) ?? { folder: '', name: selected.name }}
								highlights={highlights.get(selected.id)}
								dimensions={dims.get(selected.id) ?? null}
								status={status(selected)}
								incomplete={incomplete.has(selected.id)}
								reportHref={reportHref(selected)}
								closeHref={listHref}
								siblings={k === 'image' ? siblings : null}
								{pluginName}
							/>
						{/key}
					</aside>
				{/if}
			</div>
		</div>
	{/if}
</div>

<style>
	.artifacts {
		--hair: color-mix(in srgb, var(--color-border) 60%, transparent);
		container-type: inline-size;
		font-size: 13px;
		line-height: 18px;
		color: var(--color-text-primary);
	}
	.artifacts :global(:is(button, a, input):focus-visible) {
		outline: 2px solid var(--color-accent);
		outline-offset: 1px;
	}
	.segs {
		display: flex;
		padding: 2px;
		border-radius: 8px;
		background: var(--color-bg-secondary);
	}
	.seg {
		display: inline-flex;
		align-items: center;
		justify-content: center;
		width: 30px;
		height: 28px;
		border-radius: 6px;
		color: var(--color-text-secondary);
	}
	.seg:hover {
		color: var(--color-text-primary);
	}
	.seg.on {
		background: var(--color-bg-card);
		color: var(--color-text-primary);
	}
	/* Rows keep their hover inset; the list is pulled out so tiles line up with the toolbar. */
	.main {
		min-width: 0;
		margin: 0 -8px;
		padding-bottom: 12px;
	}
	.none {
		display: flex;
		align-items: center;
		gap: 12px;
		padding: 20px 8px 12px;
		color: var(--color-text-secondary);
	}
	.artifacts :global(.btn) {
		display: inline-flex;
		align-items: center;
		justify-content: center;
		gap: 6px;
		height: 32px;
		padding: 0 12px;
		border: 1px solid var(--color-border);
		border-radius: 8px;
		font-size: 12px;
		font-weight: 500;
		white-space: nowrap;
		color: var(--color-text-primary);
	}
	.artifacts :global(.btn:hover) {
		background: var(--color-bg-secondary);
	}
	.artifacts :global(.tool) {
		display: inline-flex;
		flex-shrink: 0;
		align-items: center;
		justify-content: center;
		width: 32px;
		height: 32px;
		border-radius: 8px;
		color: var(--color-text-secondary);
	}
	.artifacts :global(.tool:hover) {
		background: var(--color-bg-secondary);
		color: var(--color-text-primary);
	}
	.gh {
		display: flex;
		align-items: baseline;
		gap: 8px;
		padding: 14px 8px 6px;
		font-size: 12px;
		font-weight: 600;
	}
	.gh span,
	.sh {
		font-weight: 400;
		color: var(--color-text-secondary);
		font-variant-numeric: tabular-nums;
	}
	.sh {
		display: flex;
		align-items: baseline;
		gap: 8px;
		padding: 8px 8px 6px;
		font-size: 12px;
	}
	.sh b {
		min-width: 0;
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
		font-weight: 500;
		color: var(--color-text-primary);
	}
	.row {
		display: grid;
		grid-template-columns: 28px minmax(0, 1fr) auto 72px;
		align-items: center;
		column-gap: 12px;
		min-height: 44px;
		padding: 4px 8px;
		border-radius: 8px;
	}
	.row:hover,
	.th:hover {
		background: var(--color-bg-secondary);
	}
	.row.on,
	.th.on {
		background: var(--color-bg-card);
	}
	.row.dim {
		opacity: 0.7;
	}
	.tx {
		display: flex;
		flex-direction: column;
		gap: 1px;
		min-width: 0;
	}
	.nm {
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
		font-weight: 500;
	}
	mark {
		border-radius: 3px;
		background: color-mix(in srgb, var(--color-accent) 28%, transparent);
		color: inherit;
	}
	.sub {
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
		font-size: 12px;
		color: var(--color-text-secondary);
	}
	.state {
		display: flex;
		font-size: 12px;
		color: var(--color-text-secondary);
		white-space: nowrap;
	}
	.sz {
		font-size: 12px;
		text-align: right;
		color: var(--color-text-secondary);
		font-variant-numeric: tabular-nums;
	}
	.more {
		height: 32px;
		margin: 2px 0 0 4px;
		padding: 0 8px;
		border-radius: 8px;
		font-size: 12px;
		font-weight: 500;
		color: var(--color-text-secondary);
	}
	.more:hover {
		background: var(--color-bg-secondary);
		color: var(--color-text-primary);
	}
	.thumbs {
		display: grid;
		grid-template-columns: repeat(auto-fill, minmax(76px, 1fr));
		gap: 4px;
		padding: 0 4px;
	}
	.th {
		display: flex;
		flex-direction: column;
		align-items: center;
		gap: 6px;
		min-width: 0;
		padding: 6px 4px;
		border-radius: 8px;
		color: var(--color-text-secondary);
	}
	.th:hover,
	.th.on {
		color: var(--color-text-primary);
	}
	.pic {
		display: flex;
		align-items: center;
		justify-content: center;
		width: 56px;
		height: 56px;
		padding: 4px;
		border-radius: 8px;
		background: var(--color-bg-secondary);
	}
	.th:hover .pic,
	.th.on .pic {
		background: var(--color-bg-primary);
	}
	.pic img,
	.face img {
		max-width: 100%;
		max-height: 100%;
		object-fit: contain;
	}
	.cap {
		width: 100%;
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
		font-size: 11px;
		line-height: 14px;
		text-align: center;
	}
	.cards {
		display: grid;
		grid-template-columns: repeat(auto-fill, minmax(132px, 1fr));
		gap: 8px;
		padding: 0 8px;
	}
	.card {
		display: flex;
		flex-direction: column;
		min-width: 0;
		overflow: hidden;
		border-radius: 10px;
	}
	.card:hover {
		background: var(--color-bg-secondary);
	}
	.card.on {
		background: var(--color-bg-card);
	}
	.face {
		position: relative;
		display: flex;
		align-items: center;
		justify-content: center;
		height: 88px;
		padding: 12px;
		border-radius: 10px;
		background: var(--color-bg-secondary);
	}
	.ext {
		position: absolute;
		right: 8px;
		bottom: 6px;
		font-size: 10px;
		font-weight: 600;
		letter-spacing: 0.02em;
		color: var(--color-text-secondary);
	}
	.meta {
		display: flex;
		flex-direction: column;
		gap: 1px;
		padding: 8px 10px 9px;
	}
	.meta .nm {
		font-size: 12px;
	}
	.meta .sub {
		font-size: 11px;
	}
	aside {
		min-width: 0;
	}
	@container (min-width: 820px) {
		.split {
			display: grid;
			grid-template-columns: minmax(0, 1fr) 360px;
		}
		.split .main {
			margin-right: 16px;
		}
		aside {
			border-left: 1px solid var(--hair);
		}
		aside > :global(*) {
			position: sticky;
			top: 0;
		}
	}
	/* Too narrow for both: the picked file takes the list's place. */
	@container (max-width: 819px) {
		.split .main {
			display: none;
		}
	}
	@container (max-width: 640px) {
		.row {
			grid-template-columns: 28px minmax(0, 1fr) auto;
		}
		.row .sz {
			display: none;
		}
	}
</style>
