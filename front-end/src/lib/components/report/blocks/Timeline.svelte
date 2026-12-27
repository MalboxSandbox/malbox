<script lang="ts">
	import { tick } from 'svelte';
	import type { TimelineEvent } from '#lib/api/types.ts';
	import { ICONS } from '#lib/report/findings/icons.ts';
	import {
		plural,
		type DetailAction,
		type DetailSection,
		type Details,
		type FindingSetId,
		type Tone
	} from '#lib/report/findings/item.ts';
	import { registryPath } from '#lib/report/findings/registry.ts';
	import {
		activity,
		duration,
		GROUPS,
		KINDS,
		offset,
		parseTimeline,
		timelineRows,
		timeTicks,
		type EventKind,
		type KindGroup,
		type TimelineItem,
		type TimelineRow
	} from '#lib/report/timeline.ts';
	import { relatedSamplesHref } from '#lib/search/query.ts';
	import FindingDetails from '../findings/FindingDetails.svelte';
	import Glyph from '../findings/Glyph.svelte';
	import { getFindingLinks } from '../findings/state.svelte.ts';
	import StrokeIcon from '../processes/StrokeIcon.svelte';

	/**
	 * What happened in the run, in order: a strip of when, then one row per
	 * event, with bursts folded and repeats stacked. The sample's events come
	 * first; other processes are a switch away.
	 */
	interface Props {
		events: TimelineEvent[];
	}
	let { events }: Props = $props();

	const SLICES = 96;
	const LIMIT = 60;
	const ICON: Record<EventKind, string> = {
		process: ICONS.process,
		file: ICONS.file,
		registry: ICONS.registry,
		dns: ICONS.globe,
		connection: ICONS.address,
		wmi: 'M3 5a9 3 0 1 0 18 0a9 3 0 1 0 -18 0M3 5v14a9 3 0 0 0 18 0V5M3 12a9 3 0 0 0 18 0',
		step: ICONS.behaviour
	};
	const OPENS: Partial<Record<EventKind, [FindingSetId, string]>> = {
		file: ['files', 'Open in Files'],
		registry: ['registry', 'Open in Registry'],
		dns: ['network', 'Open in Network'],
		connection: ['network', 'Open in Network']
	};

	const links = getFindingLinks();
	let root = $state<HTMLElement>();

	let scope = $state<'sample' | 'all'>('sample');
	let query = $state('');
	let kind = $state<KindGroup | ''>('');
	/** First and last slice of the strip shown, or all of them. */
	let range = $state<[number, number] | null>(null);
	let open = $state<Record<string, boolean>>({});
	let limit = $state(LIMIT);
	let selected = $state<string | null>(null);

	const items = $derived(parseTimeline(events, links?.sample()));
	const length = $derived(items.length ? items[items.length - 1].seconds : 0);
	const others = $derived(items.some((i) => !i.sample));
	/** The sample's own process: the first one of its set in the run. */
	const samplePid = $derived(items.find((i) => i.sample && i.pid !== null)?.pid ?? null);

	const base = $derived.by(() => {
		const q = query.trim().toLowerCase();
		return items.filter(
			(i) =>
				(scope === 'all' || i.sample) &&
				(!q || `${i.object} ${i.image ?? ''} ${i.tag}`.toLowerCase().includes(q))
		);
	});
	const kinds = $derived.by(() => {
		const counts: Partial<Record<KindGroup, number>> = {};
		for (const i of base) counts[KINDS[i.kind].group] = (counts[KINDS[i.kind].group] ?? 0) + 1;
		return GROUPS.filter(([g]) => counts[g]).map(([id, label]) => ({
			id,
			label,
			count: counts[id]!
		}));
	});
	const narrowed = $derived(kind ? base.filter((i) => KINDS[i.kind].group === kind) : base);
	const slices = $derived(activity(narrowed, length, SLICES));
	const tallest = $derived(Math.max(1, ...slices.map((s) => s.sample + s.other)));
	const ticks = $derived(timeTicks(length));
	const inRange = $derived.by(() => {
		if (!range) return narrowed;
		const [from, to] = [slices[range[0]].from, slices[range[1]].to];
		const last = range[1] === SLICES - 1;
		return narrowed.filter((i) => i.seconds >= from && (i.seconds < to || last));
	});
	const rows = $derived(timelineRows(inRange, { open, limit }));
	const digits = $derived(items.length <= 40 ? 3 : 1);
	const picked = $derived(
		rows.find(
			(r): r is Extract<TimelineRow, { type: 'event' | 'burst' }> =>
				r.id === selected && (r.type === 'event' || r.type === 'burst')
		) ?? null
	);
	const details = $derived(picked ? describe(picked) : null);

	/** Shows other events: what was open and selected was about the old ones. */
	function narrow(change: () => void) {
		change();
		open = {};
		limit = LIMIT;
		selected = null;
	}

	function pickSlice(i: number, e: MouseEvent) {
		const s = slices[i];
		if (!s.sample && !s.other) return;
		narrow(() => {
			if (e.shiftKey && range) range = [Math.min(range[0], i), Math.max(range[1], i)];
			else range = range && range[0] === i && range[1] === i ? null : [i, i];
		});
	}

	function bar(n: number) {
		return n ? Math.max(2, Math.round(40 * Math.sqrt(n / tallest))) : 0;
	}

	function tone(i: TimelineItem): Tone {
		if (i.severity === 'critical' || i.severity === 'high') return 'hit';
		if (i.severity === 'medium') return 'warn';
		return 'quiet';
	}

	function who(i: TimelineItem): [string, string] {
		if (i.pid === null && !i.image) return ['', ''];
		// Only the sample itself reads "Sample"; what it started keeps its name.
		const name =
			others && i.pid !== null && i.pid === samplePid
				? 'Sample'
				: (i.image?.split(/[\\/]/).pop() ?? 'Unknown process');
		return [name, i.pid ?? ''];
	}

	function rowShape(i: TimelineItem) {
		return i.kind === 'process'
			? { kind: 'app' as const, outside: !i.sample, severity: null }
			: undefined;
	}

	function opener(i: TimelineItem): DetailAction[] {
		const how = OPENS[i.kind];
		if (!how || !links) return [];
		const key =
			i.kind === 'registry'
				? registryPath(i.object)
				: i.kind === 'connection'
					? i.object
					: i.object;
		const found = links.find(how[0], key);
		return found
			? [
					{
						id: 'open',
						label: how[1],
						icon: ICONS.external,
						target: { set: how[0], item: found.id }
					}
				]
			: [];
	}

	function when(i: TimelineItem, last?: TimelineItem): DetailSection {
		const date =
			i.date === null
				? undefined
				: new Date(i.date).toISOString().replace('T', ' ').replace('Z', ' UTC');
		const name =
			last && last.seconds > i.seconds
				? `${offset(i.seconds, 3)} to ${offset(last.seconds, 3)}`
				: `${offset(i.seconds, 3)} after the first event`;
		return { label: 'Time', type: 'rows', rows: [{ name, sub: date }] };
	}

	function process(i: TimelineItem): DetailSection[] {
		const [name, pid] = who(i);
		if (!name) return [];
		return [
			{
				label: i.kind === 'process' ? 'Started' : 'Process',
				type: 'rows',
				rows: [{ name, note: pid, sub: i.image && i.image !== name ? i.image : undefined }]
			}
		];
	}

	function describe(row: Extract<TimelineRow, { type: 'event' | 'burst' }>): Details {
		const i = row.item;
		if (row.type === 'burst') {
			const last = row.parts[row.parts.length - 1].all.at(-1)!;
			const where = i.kind === 'registry' ? 'Key' : 'Folder';
			return {
				title: `${plural(row.count, i.kind === 'registry' ? 'value' : 'file')} ${i.kind === 'registry' ? 'set' : 'created'} in ${row.name}`,
				icon: ICON[i.kind],
				tone: 'quiet',
				actions: [
					{ id: 'copy', label: `Copy ${where.toLowerCase()}`, icon: ICONS.copy, copy: i.parent }
				],
				sections: [
					when(i, last),
					...process(i),
					{ label: where, type: 'text', lines: [i.parent] },
					{
						label: i.kind === 'registry' ? 'Values' : 'Files',
						type: 'rows',
						rows: row.parts.map((s) => ({
							name: s.item.name,
							note: s.count > 1 ? `×${s.count}` : undefined,
							end: offset(s.item.seconds, 3)
						}))
					}
				]
			};
		}
		const sections: DetailSection[] = [when(i), ...process(i)];
		if (i.kind === 'file') sections.push({ label: 'Folder', type: 'text', lines: [i.parent] });
		if (i.kind === 'registry') {
			sections.push(
				{ label: 'Key', type: 'text', lines: [i.parent] },
				{ label: 'Value', type: 'text', lines: [i.name] }
			);
		}
		if (i.kind === 'process') sections.push({ label: 'Command', type: 'text', lines: [i.object] });
		if (i.kind === 'connection') {
			const [ip, port] = [i.object.replace(/:\d+$/, ''), i.object.match(/:(\d+)$/)?.[1]];
			sections.push({ label: 'Address', type: 'text', lines: [ip] });
			if (port) sections.push({ label: 'Port', type: 'text', lines: [port] });
		}
		if (i.kind === 'step' && i.tag) sections.push({ label: 'Step', type: 'text', lines: [i.tag] });
		if (row.count > 1)
			sections.push({ label: 'Seen', type: 'text', lines: [`${row.count} times`] });
		if (i.severity)
			sections.push({
				label: 'Severity',
				type: 'text',
				lines: [i.severity[0].toUpperCase() + i.severity.slice(1)]
			});
		if (i.technique) sections.push({ label: 'Technique', type: 'text', lines: [i.technique] });
		if (i.apis.length) sections.push({ label: 'APIs', type: 'text', lines: [i.apis.join(', ')] });
		for (const [k, v] of i.extra)
			sections.push({ label: k.replace(/_/g, ' '), type: 'text', lines: [v] });
		const copy =
			i.kind === 'file'
				? 'Copy path'
				: i.kind === 'registry'
					? 'Copy key'
					: i.kind === 'process'
						? 'Copy command'
						: 'Copy';
		const network =
			i.kind === 'dns' ? 'network.domain' : i.kind === 'connection' ? 'network.ipv4' : null;
		const value = i.kind === 'connection' ? i.object.replace(/:\d+$/, '') : i.object;
		return {
			title:
				i.kind === 'step'
					? i.name
					: i.kind === 'process'
						? i.object.split(/[\\/]/).pop()!.split(' ')[0]
						: i.name,
			sub: KINDS[i.kind].one === 'Step' ? undefined : KINDS[i.kind].one,
			icon: ICON[i.kind],
			tone: tone(i),
			actions: [
				{
					id: 'copy',
					label: copy,
					icon: ICONS.copy,
					copy: i.kind === 'registry' ? `${i.parent}\\${i.name}` : i.object
				},
				...opener(i),
				...(network
					? [
							{
								id: 'related',
								label: 'Find in other samples',
								icon: ICONS.search,
								small: true,
								href: relatedSamplesHref(network, value)
							}
						]
					: [])
			],
			sections
		};
	}

	async function pick(row: TimelineRow) {
		if (row.type === 'burst') {
			open = { ...open, [row.id]: !row.open };
			selected = row.id;
		} else if (row.type === 'event') {
			selected = selected === row.id ? null : row.id;
		}
	}

	async function onkeydown(e: KeyboardEvent) {
		if (e.key === 'Escape' && selected) {
			selected = null;
			return;
		}
		const step = { ArrowDown: 1, ArrowUp: -1 }[e.key];
		const order = rows.filter((r) => r.type === 'event' || r.type === 'burst');
		if (!step || !order.length) return;
		e.preventDefault();
		const at = order.findIndex((r) => r.id === selected);
		selected = order[Math.max(0, Math.min(order.length - 1, at + step))].id;
		await tick();
		const el = root?.querySelector<HTMLElement>(`[data-row="${selected}"]`);
		el?.focus({ preventScroll: true });
		el?.scrollIntoView({ block: 'nearest' });
	}
</script>

{#snippet icon(i: TimelineItem)}
	<span class="icon" title={KINDS[i.kind].one === 'Step' ? undefined : KINDS[i.kind].one}>
		<Glyph icon={ICON[i.kind]} shape={rowShape(i)} tone={tone(i)} plain />
	</span>
{/snippet}

{#snippet proc(i: TimelineItem)}
	{@const [name, pid] = who(i)}
	<span class="who"
		><span class="cut">{name}</span>{#if pid}<span class="small">{pid}</span>{/if}</span
	>
{/snippet}

<div class="timeline" bind:this={root}>
	<div class="bar">
		<label class="find">
			<StrokeIcon path={ICONS.search} />
			<input
				type="text"
				placeholder="Filter"
				aria-label="Filter events"
				value={query}
				oninput={(e) => narrow(() => (query = e.currentTarget.value))}
			/>
		</label>
		{#if kinds.length > 1}
			<div class="chips" role="group" aria-label="Show only">
				<button
					type="button"
					class="chip"
					class:on={kind === ''}
					aria-pressed={kind === ''}
					onclick={() => narrow(() => (kind = ''))}
					>All <span class="n">{base.length.toLocaleString('en-US')}</span></button
				>
				{#each kinds as k (k.id)}
					<button
						type="button"
						class="chip"
						class:on={kind === k.id}
						aria-pressed={kind === k.id}
						onclick={() => narrow(() => (kind = kind === k.id ? '' : k.id))}
						>{k.label} <span class="n">{k.count.toLocaleString('en-US')}</span></button
					>
				{/each}
			</div>
		{/if}
		{#if range}
			<button
				type="button"
				class="chip range"
				aria-label="Show the whole run"
				onclick={() => narrow(() => (range = null))}
				>{offset(slices[range[0]].from, 0)} to {offset(slices[range[1]].to, 0)}
				<StrokeIcon path={ICONS.close} size={13} /></button
			>
		{/if}
		<div class="tools">
			{#if others}
				<div class="segs" role="group" aria-label="Processes">
					{#each [['sample', 'Sample'], ['all', 'All processes']] as const as [id, name] (id)}
						<button
							type="button"
							class="seg"
							class:on={scope === id}
							aria-pressed={scope === id}
							onclick={() => narrow(() => ((scope = id), (kind = '')))}>{name}</button
						>
					{/each}
				</div>
			{/if}
		</div>
	</div>

	{#if length > 0}
		<div class="strip">
			<div
				class="slices"
				role="group"
				aria-label="Events over time; pick a stretch to show only it, shift-click to widen it"
			>
				{#each slices as s, i (i)}
					{@const n = s.sample + s.other}
					{@const h = bar(n)}
					{@const own = n ? Math.round((h * s.sample) / n) : 0}
					<button
						type="button"
						class="slice"
						class:in={range && i >= range[0] && i <= range[1]}
						class:out={range && (i < range[0] || i > range[1])}
						disabled={!n}
						title="{offset(s.from, 0)} to {offset(s.to, 0)}: {plural(n, 'event')}"
						aria-label="{offset(s.from, 0)} to {offset(s.to, 0)}: {plural(n, 'event')}"
						onclick={(e) => pickSlice(i, e)}
					>
						{#if own}<span class="own" style:height="{own}px"></span>{/if}
						{#if h - own}<span class="rest" style:height="{h - own}px"></span>{/if}
					</button>
				{/each}
			</div>
			<div class="ticks" aria-hidden="true">
				{#each ticks as t, i (t.seconds)}
					<span class:first={i === 0} class:last={t.at > 0.97} style:left="{t.at * 100}%"
						>{t.label}</span
					>
				{/each}
			</div>
		</div>
	{/if}

	<div class="body" class:split={details}>
		<!-- svelte-ignore a11y_no_noninteractive_element_interactions (arrow keys move between the row buttons inside) -->
		<div class="main" role="group" aria-label="Events" {onkeydown}>
			{#each rows as row (row.id)}
				{#if row.type === 'quiet'}
					<div class="quiet"><span>{duration(row.seconds)} later</span></div>
				{:else if row.type === 'more'}
					<button type="button" class="more" onclick={() => (limit += LIMIT)}
						>Show {Math.min(LIMIT, row.count)} more</button
					>
				{:else}
					{@const i = row.item}
					<div
						class="row"
						class:inside={row.type === 'event' && row.inside}
						class:dim={others && !i.sample}
						class:on={selected === row.id}
					>
						<span class="time"
							>{offset(i.seconds, row.type === 'event' && row.inside ? 3 : digits)}</span
						>
						<button
							type="button"
							class="name"
							data-row={row.id}
							aria-pressed={row.type === 'event' ? selected === row.id : undefined}
							aria-expanded={row.type === 'burst' ? row.open : undefined}
							onclick={() => pick(row)}
						>
							{#if row.type === 'burst'}
								<span class="chev" class:open={row.open}><StrokeIcon path={ICONS.chevron} /></span>
							{/if}
							{@render icon(i)}
							{#if i.tag}<span class="pill">{i.tag}</span>{/if}
							<span class="main-text" title={i.object}
								>{row.type === 'burst' ? row.name : i.name}</span
							>
							{#if row.count > 1}<span class="small">×{row.count}</span>{/if}
							<span class="place"
								>{row.type === 'burst' ? row.names : row.inside ? '' : i.place}</span
							>
						</button>
						{@render proc(i)}
					</div>
				{/if}
			{:else}
				<div class="none">
					<span>No events match</span>
					<button
						type="button"
						class="btn"
						onclick={() => narrow(() => ((query = ''), (kind = ''), (range = null)))}
						>Clear filters</button
					>
				</div>
			{/each}
		</div>
		{#if details && picked}
			<aside aria-label="Details">
				{#key picked.id}
					<FindingDetails {details} flat onclose={() => (selected = null)} onpick={() => {}} />
				{/key}
			</aside>
		{/if}
	</div>
</div>

<style>
	.timeline {
		--hair: color-mix(in srgb, var(--color-border) 60%, transparent);
		container-type: inline-size;
		overflow: clip;
		border: 1px solid var(--hair);
		border-radius: 12px;
		font-size: 13px;
		line-height: 18px;
		color: var(--color-text-primary);
	}
	.timeline :global(:is(button, a, input):focus-visible) {
		outline: 2px solid var(--color-accent);
		outline-offset: 1px;
	}
	/* The bar is the one the finding components (Finding.svelte) have. */
	.bar {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 8px;
		padding: 10px 12px;
		border-bottom: 1px solid var(--hair);
	}
	.find {
		display: flex;
		flex: 0 1 200px;
		min-width: 90px;
		align-items: center;
		gap: 8px;
		height: 32px;
		padding: 0 10px;
		border-radius: 8px;
		background: var(--color-bg-secondary);
		color: var(--color-text-secondary);
	}
	.find:focus-within {
		outline: 2px solid var(--color-accent);
	}
	.find input {
		width: 100%;
		min-width: 0;
		border: 0;
		outline: 0 !important;
		background: transparent;
		font-size: 12px;
		color: var(--color-text-primary);
	}
	.find input::placeholder {
		color: var(--color-text-secondary);
	}
	.chips {
		display: flex;
		flex-wrap: wrap;
		gap: 2px;
	}
	.seg,
	.chip {
		padding: 0 10px;
		font-size: 12px;
		font-weight: 500;
		white-space: nowrap;
		color: var(--color-text-secondary);
	}
	.chip {
		display: inline-flex;
		align-items: center;
		gap: 6px;
		height: 32px;
		border-radius: 8px;
	}
	.chip.range {
		padding-right: 6px;
		background: var(--color-bg-tertiary);
		color: var(--color-text-primary);
	}
	.seg {
		height: 28px;
		border-radius: 6px;
	}
	.seg:hover,
	.chip:hover {
		color: var(--color-text-primary);
	}
	.seg.on,
	.chip.on {
		background: var(--color-bg-card);
		color: var(--color-text-primary);
	}
	.n {
		font-weight: 400;
		font-variant-numeric: tabular-nums;
	}
	.segs {
		display: flex;
		padding: 2px;
		border-radius: 8px;
		background: var(--color-bg-secondary);
	}
	.tools {
		display: flex;
		align-items: center;
		gap: 12px;
		margin-left: auto;
	}
	.strip {
		padding: 12px 16px 8px;
		border-bottom: 1px solid var(--hair);
	}
	.slices {
		display: flex;
		gap: 1px;
		height: 40px;
	}
	.slice {
		display: flex;
		flex: 1 1 0;
		flex-direction: column-reverse;
		min-width: 0;
		border-radius: 2px;
	}
	.slice:not(:disabled):hover {
		background: var(--color-bg-secondary);
	}
	.slice:disabled {
		cursor: default;
	}
	.slice.in {
		background: var(--color-bg-card);
	}
	.slice span {
		display: block;
		flex: none;
		border-radius: 1px;
	}
	.own {
		background: #8b9cfc;
	}
	.rest {
		background: #4a4d57;
	}
	.own + .rest {
		margin-bottom: 1px;
	}
	.slice.out span {
		opacity: 0.35;
	}
	.ticks {
		position: relative;
		height: 16px;
		margin-top: 6px;
		font-size: 11px;
		line-height: 16px;
		color: var(--color-text-secondary);
		font-variant-numeric: tabular-nums;
	}
	.ticks span {
		position: absolute;
		transform: translateX(-50%);
		white-space: nowrap;
	}
	.ticks .first {
		transform: none;
	}
	.ticks .last {
		transform: translateX(-100%);
	}
	.main {
		min-width: 0;
		max-height: 448px;
		overflow: auto;
		padding: 4px 8px 8px;
		scrollbar-width: thin;
		scrollbar-color: var(--color-border) transparent;
	}
	.row {
		position: relative;
		display: grid;
		grid-template-columns: 64px minmax(0, 1fr) 168px;
		align-items: center;
		column-gap: 12px;
		height: 32px;
		padding: 0 8px;
		border-radius: 8px;
	}
	.row:hover {
		background: var(--color-bg-secondary);
	}
	.row.on {
		background: var(--color-bg-card);
	}
	.row.dim,
	.row.dim .who {
		color: var(--color-text-secondary);
	}
	.time {
		font-size: 12px;
		text-align: right;
		white-space: nowrap;
		color: var(--color-text-secondary);
		font-variant-numeric: tabular-nums;
	}
	.name {
		display: flex;
		align-items: center;
		min-width: 0;
		height: 32px;
		padding-left: 0;
		text-align: left;
	}
	.name::after {
		content: '';
		position: absolute;
		inset: 0;
		border-radius: 8px;
	}
	.timeline .name:focus-visible {
		outline: 0;
	}
	.name:focus-visible::after {
		outline: 2px solid var(--color-accent);
		outline-offset: -2px;
	}
	.inside .name {
		padding-left: 24px;
	}
	.chev {
		display: inline-flex;
		margin: 0 6px 0 -20px;
		color: var(--color-text-secondary);
		transition: transform 0.15s;
	}
	.chev.open {
		transform: rotate(90deg);
	}
	.row:has(.chev) .name {
		padding-left: 20px;
	}
	.icon {
		display: inline-flex;
		flex-shrink: 0;
		justify-content: center;
		width: 20px;
		margin-right: 8px;
	}
	.icon :global(.shape) {
		--size: 20px;
		--glyph: 12px;
	}
	.pill {
		flex-shrink: 0;
		margin-right: 8px;
		padding: 0 6px;
		border-radius: 6px;
		background: var(--color-bg-tertiary);
		font-size: 12px;
		line-height: 20px;
		font-weight: 500;
		white-space: nowrap;
		color: var(--color-text-secondary);
	}
	.main-text {
		flex: 0 0 auto;
		max-width: 62%;
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: pre;
	}
	.place {
		flex: 1 1 auto;
		min-width: 0;
		margin-left: 10px;
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: pre;
		color: var(--color-text-secondary);
	}
	.small {
		flex-shrink: 0;
		margin-left: 6px;
		font-size: 12px;
		color: var(--color-text-secondary);
		font-variant-numeric: tabular-nums;
	}
	.who {
		display: flex;
		align-items: center;
		justify-content: flex-end;
		min-width: 0;
	}
	.cut {
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}
	.quiet {
		display: grid;
		grid-template-columns: 64px minmax(0, 1fr);
		column-gap: 12px;
		align-items: center;
		height: 28px;
		padding: 0 8px;
		font-size: 12px;
		color: var(--color-text-secondary);
	}
	.quiet span {
		display: flex;
		grid-column: 2;
		align-items: center;
		gap: 10px;
	}
	.quiet span::after {
		content: '';
		flex: 1;
		height: 1px;
		background: var(--hair);
	}
	.more {
		height: 32px;
		margin-left: 84px;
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
	.none {
		display: flex;
		align-items: center;
		gap: 12px;
		padding: 16px 8px 12px;
		color: var(--color-text-secondary);
	}
	.timeline :global(.btn) {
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
	.timeline :global(.btn:hover) {
		background: var(--color-bg-secondary);
	}
	.timeline :global(.tool) {
		display: inline-flex;
		flex-shrink: 0;
		align-items: center;
		justify-content: center;
		width: 32px;
		height: 32px;
		border-radius: 8px;
		color: var(--color-text-secondary);
	}
	.timeline :global(.tool:hover) {
		background: var(--color-bg-secondary);
		color: var(--color-text-primary);
	}
	aside {
		min-width: 0;
	}
	@container (min-width: 820px) {
		.split {
			display: grid;
			grid-template-columns: minmax(0, 1fr) 326px;
		}
		aside {
			border-left: 1px solid var(--hair);
		}
	}
	/* Too narrow for both: the details take the list's place. */
	@container (max-width: 819px) {
		.split .main {
			display: none;
		}
	}
	@container (max-width: 640px) {
		.find {
			order: 2;
			flex: 1 1 100%;
		}
		.chips {
			order: 3;
			flex-wrap: nowrap;
			width: 100%;
			overflow-x: auto;
			scrollbar-width: none;
		}
		.row {
			grid-template-columns: 56px minmax(0, 1fr);
		}
		.who {
			display: none;
		}
	}
	@media (prefers-reduced-motion: reduce) {
		.chev {
			transition: none;
		}
	}
</style>
