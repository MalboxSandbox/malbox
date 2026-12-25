<script lang="ts">
	import { untrack } from 'svelte';
	import {
		behaviours,
		formatTime,
		FINDING_LABELS,
		hasIcon,
		type FindingKind,
		type ProcessEdge,
		type ProcessNode
	} from '#lib/report/processes.ts';
	import {
		graphLayout,
		graphLine,
		graphMoreLine,
		LIST_TOP,
		listLayout,
		ROW_HEIGHT,
		TREE_TOP,
		treeLayout,
		treeLine,
		treeMoreLine,
		type Line,
		type Point,
		type Position,
		type ProcessSort,
		type ProcessViewMode
	} from '#lib/report/processLayout.ts';
	import type { ProcessExplorer } from './explorer.svelte.ts';
	import { FINDING_ICONS, HEXAGON, SQUARE, UI_ICONS } from './icons.ts';
	import FindingTile from './FindingTile.svelte';
	import ProcessShape from './ProcessShape.svelte';
	import StrokeIcon from './StrokeIcon.svelte';

	/**
	 * The processes as a graph, a tree or a list. The three views share their
	 * nodes: each is one element that moves to its place in the view. With
	 * `onopen` it is a preview: no tools and no selection, a node opens the
	 * full view.
	 */
	interface Props {
		explorer: ProcessExplorer;
		mode: ProcessViewMode;
		height: number;
		onopen?: (id: string) => void;
	}
	let { explorer, mode, height, onopen }: Props = $props();

	/** Past this many, nodes that are not drawn are left out of the page. */
	const KEEP_HIDDEN = 200;
	const MARGIN = 20;
	/** Room the tools take at the top of the graph. */
	const TOOLS = 44;

	const preview = $derived(!!onopen);
	const graphMode = $derived(mode === 'graph');
	const relations = $derived(explorer.relations);
	const shown = $derived(explorer.shown);

	let width = $state(792);
	// Row columns: where the findings start, and the right edge of the last text.
	const roomy = $derived(width >= 560);
	const findingsX = $derived(
		mode === 'list' ? Math.max(210, Math.round(width * 0.38)) : Math.round(width * 0.58)
	);
	const rightX = $derived(width - MARGIN);

	/** Finding icons on a node; the rest is a count. */
	const tileLimit = $derived(mode === 'list' ? 3 : 4);

	let sort = $state<ProcessSort>('severity');
	let ascending = $state(false);
	function sortBy(key: ProcessSort) {
		if (sort === key) ascending = !ascending;
		else {
			sort = key;
			ascending = key !== 'severity';
		}
	}

	const graphAt = $derived(graphLayout(relations, shown));
	const treeAt = $derived(
		treeLayout(relations, shown, explorer.closed, width, Math.max(60, findingsX - 240))
	);
	const listAt = $derived(listLayout(relations, shown, sort, ascending, width));
	const layout = $derived(mode === 'graph' ? graphAt : mode === 'tree' ? treeAt : listAt);
	const place = $derived(new Map(layout.order.map((id, i) => [id, i])));

	const nodes = $derived(
		explorer.graph.nodes.length <= KEEP_HIDDEN
			? explorer.graph.nodes
			: explorer.graph.nodes.filter((n) => shown.visible.has(n.id))
	);

	// ---- how a node reads ----
	const lit = (id: string) =>
		!explorer.hits || explorer.hits.has(id) || (!preview && explorer.chain.has(id));

	/** Whether the list needs its column of icons. */
	const anyIcon = $derived(
		explorer.graph.nodes.some((n) => behaviours(n.findings).length > 0) ||
			explorer.graph.edges.some((e) => e.action !== null && hasIcon(e.action, e.severity))
	);

	const isStack = (id: string) => shown.closedStacks.has(id);
	/** How many processes a drawn node stands for, 0 for one. */
	const pile = (id: string) => {
		const n = explorer.peers(id).length;
		return n > 1 ? n : 0;
	};

	function opacity(n: ProcessNode, p: Position): number {
		if (!p.visible) return 0;
		if (explorer.future(n.time)) return 0.2;
		return lit(n.id) ? 1 : 0.25;
	}

	function describe(n: ProcessNode): string {
		return [n.name, ...n.findings.map((f) => f.label)].join('. ');
	}

	/** The words a list row leads with: its worst finding, or what was done to it. */
	function rowText(n: ProcessNode, way: ProcessEdge | undefined): { text: string; quiet: boolean } {
		const f = n.findings[0];
		if (f) return { text: f.label, quiet: false };
		if (!way?.action) return { text: '', quiet: true };
		return {
			text: `${way.verb} by ${relations.byId.get(way.from)!.name}`,
			quiet: true
		};
	}

	function rightText(n: ProcessNode, way: ProcessEdge | undefined): string {
		if (mode === 'list') return n.time === null ? '' : formatTime(n.time);
		const time = way ? way.time : n.time;
		return [way?.action ? way.verb : '', time === null ? '' : formatTime(time)]
			.filter(Boolean)
			.join(' · ');
	}

	// ---- connectors ----
	interface Drawn extends Line {
		key: string;
		cls: string;
		hot: boolean;
		edge: ProcessEdge | null;
		ghost: boolean;
	}
	const EMPTY = { stub: '', head: '', icon: null };

	function lineState(e: ProcessEdge) {
		const hot =
			!preview &&
			!explorer.future(e.time) &&
			relations.inEdge.get(e.to) === e &&
			explorer.chain.has(e.to);
		const hits = explorer.hits;
		const ghost =
			explorer.future(e.time) || (!!hits && !hot && !(hits.has(e.from) && hits.has(e.to)));
		return { hot, ghost };
	}
	/** A line that leads to something greyed is grey too. */
	const faint = (id: string) => explorer.greyQuiet && relations.byId.get(id)!.quiet;

	function draw(e: ProcessEdge, line: Line): Drawn {
		const { hot, ghost } = lineState(e);
		const cls = [e.action ? `act ${e.severity ?? ''}` : '', faint(e.to) ? 'faint' : '']
			.concat(ghost ? 'ghost' : hot ? 'hot' : '')
			.join(' ');
		return { ...line, key: `${e.from}>${e.to}:${e.action ?? ''}`, cls, hot, ghost, edge: e };
	}
	// Lit lines last, on top of the others.
	const order = (lines: Drawn[]) => lines.sort((a, b) => Number(a.hot) - Number(b.hot));

	const lineKind = (e: ProcessEdge) =>
		e.action === null ? 'start' : hasIcon(e.action, e.severity) ? 'action' : 'contact';
	const graphLines = $derived.by(() => {
		const { at, more } = graphAt;
		const lines = explorer.graph.edges
			.filter((e) => shown.visible.has(e.from) && shown.visible.has(e.to))
			.map((e) =>
				draw(e, graphLine(at.get(e.from)!, at.get(e.to)!, lineKind(e), pile(e.from) > 0))
			);
		for (const [id, p] of more) {
			const d = graphMoreLine(at.get(id)!, p, pile(id) > 0);
			lines.push({
				...EMPTY,
				d,
				key: `${id}>more`,
				cls: 'faint',
				hot: false,
				ghost: false,
				edge: null
			});
		}
		return order(lines);
	});
	const treeLines = $derived.by(() => {
		if (mode !== 'tree') return [];
		const { at, more } = treeAt;
		const lines: Drawn[] = [];
		for (const e of relations.inEdge.values()) {
			const to = at.get(e.to)!;
			if (to.visible) lines.push(draw(e, treeLine(at.get(e.from)!, to, e.action !== null)));
		}
		for (const [id, p] of more) {
			const d = treeMoreLine(at.get(id)!, p);
			lines.push({
				...EMPTY,
				d,
				key: `${id}>more`,
				cls: 'faint',
				hot: false,
				ghost: false,
				edge: null
			});
		}
		return order(lines);
	});

	const mores = $derived(
		[...layout.more].map(([id, p]) => {
			const ids = id === '' ? [...shown.more.keys()] : [id];
			const count = ids.reduce((sum, k) => sum + (shown.more.get(k) ?? 0), 0);
			return { id, p, ids, count };
		})
	);

	// ---- zoom and pan (graph) ----
	let zoom = $state(1);
	let offset = $state.raw<Point>({ x: 0, y: 0 });
	let dragging = $state(false);

	const inset = $derived(preview ? 0 : TOOLS);
	const fit = $derived(
		Math.max(0.2, Math.min(1, width / graphAt.width, (height - inset) / graphAt.height))
	);
	const zooms = $derived([...(fit < 1 ? [fit] : []), 1, 1.4, 1.9]);
	// The narrower page gets the whole graph rather than its left part.
	const scale = $derived(
		!graphMode
			? 1
			: preview
				? Math.max(0.6, Math.min(1, width / graphAt.width))
				: Math.max(fit, zoom)
	);

	/** Keeps the graph in the view, centred along a side it does not fill. */
	function clamp(p: Point, k: number): Point {
		const along = (v: number, room: number, size: number, start: number) =>
			size * k <= room - 2 * start
				? (room - size * k) / 2
				: Math.min(start, Math.max(room - size * k, v));
		return {
			x: along(p.x, width, graphAt.width, 0),
			y: along(p.y, height, graphAt.height, inset)
		};
	}
	const shift = $derived(graphMode ? clamp(offset, scale) : { x: 0, y: 0 });
	const canPan = $derived(
		graphMode && (graphAt.width * scale > width + 1 || graphAt.height * scale > height - inset + 1)
	);

	/** The shortest move that brings a node into sight. */
	function toward(id: string, from: Point, k: number): Point {
		const p = graphAt.at.get(id);
		if (!p) return from;
		const [x, y] = [p.x * k, p.y * k];
		const near = (v: number, at: number, lo: number, hi: number) =>
			at + v < lo ? lo - at : at + v > hi ? hi - at : v;
		return clamp(
			{
				x: near(from.x, x, 80 * k, width - 80 * k),
				y: near(from.y, y, inset + 30 * k, height - 100 * k)
			},
			k
		);
	}
	function zoomTo(k: number) {
		zoom = k;
		const p = explorer.selected ? graphAt.at.get(explorer.selected) : undefined;
		if (p) offset = clamp({ x: width / 2 - p.x * k, y: height / 2 - p.y * k }, k);
	}
	const zoomIn = () => zoomTo(zooms.find((z) => z > scale + 1e-6) ?? scale);
	const zoomOut = () => zoomTo(zooms.findLast((z) => z < scale - 1e-6) ?? scale);
	function zoomFit() {
		zoom = zooms[0];
		offset = { x: 0, y: inset };
	}

	function startPan(e: PointerEvent) {
		const on = e.target as HTMLElement;
		if (!canPan || e.button !== 0 || e.pointerType === 'touch') return;
		if (on.closest('.node, .float, .legend, button, input')) return;
		e.preventDefault();
		const view = e.currentTarget as HTMLElement;
		const from = { x: e.clientX - shift.x, y: e.clientY - shift.y };
		view.setPointerCapture(e.pointerId);
		dragging = true;
		const move = (m: PointerEvent) => {
			offset = clamp({ x: m.clientX - from.x, y: m.clientY - from.y }, scale);
		};
		const stop = () => {
			dragging = false;
			view.removeEventListener('pointermove', move);
			view.removeEventListener('lostpointercapture', stop);
		};
		view.addEventListener('pointermove', move);
		view.addEventListener('lostpointercapture', stop);
	}

	// A newly selected node comes into sight: the graph moves, the rows scroll.
	let pane = $state<HTMLElement | null>(null);
	let settled = '';
	$effect(() => {
		const id = explorer.selected;
		const now = `${mode}:${id}`;
		if (!id || preview || !pane || now === settled) return;
		const first = settled === '';
		settled = now;
		untrack(() => {
			if (mode === 'graph') {
				offset = toward(id, first ? { x: 0, y: inset } : shift, scale);
				pane!.scrollTop = 0;
				return;
			}
			const p = layout.at.get(id);
			if (!p) return;
			const band = mode === 'tree' ? TREE_TOP - 8 : LIST_TOP;
			const top = p.y - ROW_HEIGHT / 2 - band;
			const bottom = p.y + ROW_HEIGHT / 2 - pane!.clientHeight;
			if (pane!.scrollTop > top || pane!.scrollTop < bottom) {
				const middle = p.y - (pane!.clientHeight + band) / 2;
				pane!.scrollTo({ top: Math.max(0, middle), behavior: 'smooth' });
			}
		});
	});

	// ---- picking and the keyboard ----
	function pick(id: string) {
		if (onopen) onopen(id);
		else explorer.select(id);
	}

	/** Where an arrow key leads from a node. */
	function neighbour(id: string, key: string): string | null {
		const step = key === 'ArrowDown' ? 1 : key === 'ArrowUp' ? -1 : 0;
		if (step && mode !== 'graph') return layout.order[place.get(id)! + step] ?? null;
		if (step) {
			const column = graphAt.column.get(id);
			const same = graphAt.order.filter((x) => graphAt.column.get(x) === column);
			return same[same.indexOf(id) + step] ?? null;
		}
		if (mode === 'list') return null;
		if (key === 'ArrowLeft') return explorer.parent(id);
		return shown.children.get(id)?.[0] ?? null;
	}
	function onkeydown(e: KeyboardEvent, id: string) {
		if (e.target !== e.currentTarget) return;
		if (e.key === 'Enter' || e.key === ' ') {
			e.preventDefault();
			pick(id);
			return;
		}
		if (!/^Arrow(Up|Down|Left|Right)$/.test(e.key)) return;
		e.preventDefault();
		if (mode === 'tree' && relations.children.has(id)) {
			const open = !explorer.closed[id];
			if ((e.key === 'ArrowLeft' && open) || (e.key === 'ArrowRight' && !open)) {
				explorer.toggle(id);
				return;
			}
		}
		const to = neighbour(id, e.key);
		if (to === null) return;
		if (!preview) explorer.select(to);
		pane
			?.querySelector<HTMLElement>(`[data-id="${CSS.escape(to)}"]`)
			?.focus({ preventScroll: true });
	}

	let legend = $state(false);
	let legendRoot = $state<HTMLElement | null>(null);
	function closeLegend(e: Event) {
		if (!legend) return;
		if (e instanceof KeyboardEvent ? e.key === 'Escape' : !legendRoot?.contains(e.target as Node)) {
			legend = false;
		}
	}
	const LEGEND = (Object.keys(FINDING_LABELS) as FindingKind[]).filter((k) => k !== 'other');
</script>

<svelte:window onpointerdown={closeLegend} onkeydown={closeLegend} />

{#snippet lines(list: Drawn[])}
	{#each list as l (l.key)}
		<g class="line {l.cls}">
			<path class="main" d={l.d} />
			{#if l.stub}<path class="stub" d={l.stub} />{/if}
			{#if l.head}<path class="head" d={l.head} />{/if}
		</g>
	{/each}
{/snippet}

{#snippet sorter(key: ProcessSort, label: string, style: string)}
	<button
		type="button"
		class="sorter"
		class:on={sort === key}
		class:ascending={sort === key && ascending}
		class:end={key === 'time'}
		{style}
		onclick={() => sortBy(key)}
	>
		{label}<StrokeIcon path={UI_ICONS.arrow} size={12} />
	</button>
{/snippet}

<!-- svelte-ignore a11y_no_static_element_interactions -->
<div
	class="view {mode}"
	class:pannable={canPan}
	class:dragging
	style="height: {height}px"
	bind:clientWidth={width}
	onpointerdown={startPan}
>
	<span class="dots"></span>
	<div class="pane" bind:this={pane}>
		<div
			class="stage"
			style="width: {layout.width}px; height: {layout.height}px; transform: translate({shift.x}px, {shift.y}px) scale({scale})"
		>
			{#each nodes as n (n.id)}
				{@const p = layout.at.get(n.id)!}
				{@const way = relations.inEdge.get(n.id)}
				{@const count = pile(n.id)}
				{@const stack = isStack(n.id)}
				{@const members = relations.stacks.get(n.id)}
				{@const quiet = explorer.greyQuiet && n.quiet}
				{@const selected = !preview && n.id === explorer.selected}
				{@const row = rowText(n, way)}
				{@const tiles = behaviours(n.findings)}
				{@const wayIcon = !!way?.action && hasIcon(way.action, way.severity)}
				{@const acted = mode === 'list' && !n.findings.length && wayIcon}
				{@const reached = n.protocol ?? n.contact}
				<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
				<div
					class="node"
					class:selected
					class:quiet
					class:away={!p.visible}
					data-id={n.id}
					style="transform: translate({p.x}px, {p.y}px); opacity: {opacity(
						n,
						p
					)}; transition-delay: {Math.min(24, place.get(n.id) ?? 0) * 14}ms, 0ms"
					role={preview ? 'link' : 'button'}
					tabindex={p.visible ? 0 : -1}
					aria-pressed={preview ? undefined : selected}
					aria-hidden={!p.visible}
					aria-label={describe(n)}
					title={describe(n)}
					onclick={() => pick(n.id)}
					onkeydown={(e) => onkeydown(e, n.id)}
				>
					{#if !graphMode}
						<span class="hit" style="left: {-p.x}px; width: {width}px"></span>
					{/if}
					<span class="anchor">
						<ProcessShape
							node={n}
							size={graphMode ? 'graph' : 'row'}
							{selected}
							{quiet}
							stacked={count > 0}
							pulse={explorer.pulse?.id === n.id ? explorer.pulse.n : 0}
						/>
					</span>

					<span
						class="label"
						style={graphMode ? '' : `max-width: ${(roomy ? findingsX : rightX - 60) - p.x - 40}px`}
					>
						<span class="name">{n.name}</span>
						{#if count && !stack}
							<span class="pid">×{count}</span>
						{:else if !stack && (n.pid || (!graphMode && n.protocol))}
							<span class="pid">{n.pid ?? n.protocol}</span>
						{/if}
						{#if stack}
							<button
								type="button"
								class="count"
								disabled={preview}
								title="Unstack: show all {count}"
								aria-label="Unstack: show all {count}"
								onclick={(e) => {
									e.stopPropagation();
									explorer.toggleStack(n.id);
								}}>×{count}</button
							>
						{:else if members && explorer.unstacked(n.id) && p.visible}
							<button
								type="button"
								class="tool"
								title="Stack these {members.length} identical"
								aria-label="Stack these {members.length} identical"
								onclick={(e) => {
									e.stopPropagation();
									explorer.toggleStack(n.id);
								}}><StrokeIcon path={UI_ICONS.stack} /></button
							>
						{/if}
						{#if !graphMode && n.sample}<span class="tag">Sample</span>{/if}
						{#if mode === 'tree' && relations.children.has(n.id)}
							{@const open = !explorer.closed[n.id]}
							<button
								type="button"
								class="tool fold"
								class:shut={!open}
								aria-expanded={open}
								title="{open ? 'Collapse' : 'Expand'} {n.name}"
								aria-label="{open ? 'Collapse' : 'Expand'} {n.name}"
								onclick={(e) => {
									e.stopPropagation();
									explorer.toggle(n.id);
								}}><StrokeIcon path={UI_ICONS.chevron} /></button
							>
						{/if}
					</span>

					{#if graphMode}
						{#if n.sample || n.tags.length || tiles.length || reached}
							<span class="effects">
								{#if n.sample}<span class="tag">Sample</span>{/if}
								{#each n.tags as tag (tag)}<span class="tag">{tag}</span>{/each}
								{#each tiles.slice(0, tileLimit) as t (t.kind)}
									<FindingTile kind={t.kind} severity={t.severity} title={t.title} />
								{/each}
								{#if tiles.length > tileLimit}<span>+{tiles.length - tileLimit}</span>{/if}
								{reached ?? ''}
							</span>
						{/if}
					{:else}
						{#if roomy}
							<span
								class="effects"
								style="left: {findingsX - p.x}px; max-width: {rightX -
									findingsX -
									(mode === 'list' ? 90 : 150)}px"
							>
								<span class="tiles" class:iconless={!anyIcon}>
									{#each tiles.slice(0, tileLimit) as t (t.kind)}
										<FindingTile kind={t.kind} severity={t.severity} title={t.title} />
									{/each}
									{#if acted}
										<FindingTile kind={way!.action!} severity={way!.severity} title={way!.verb} />
									{/if}
								</span>
								{#if mode === 'tree' && tiles.length > tileLimit}
									<span>+{tiles.length - tileLimit}</span>
								{/if}
								{#if mode === 'list'}
									<span class="words" class:muted={row.quiet}>{row.text}</span>
									{#if n.findings.length > 1}<span>+{n.findings.length - 1}</span>{/if}
								{/if}
							</span>
						{/if}
						<span class="right" style="left: {rightX - p.x}px">
							{#if mode === 'tree' && wayIcon}
								<FindingTile kind={way!.action!} severity={way!.severity} />
							{/if}
							{rightText(n, way)}
						</span>
					{/if}
				</div>
			{/each}

			<svg class="layer" class:off={!graphMode} width={graphAt.width} height={graphAt.height}>
				{@render lines(graphLines)}
			</svg>
			<svg class="layer" class:off={mode !== 'tree'} width={treeAt.width} height={treeAt.height}>
				{@render lines(treeLines)}
			</svg>

			{#each mores as m (m.id)}
				<button
					type="button"
					class="more"
					style="transform: translate({m.p.x}px, {m.p.y}px) translate({graphMode
						? '-50%'
						: '-14px'}, -50%)"
					title="{m.count} more without findings"
					onclick={() => explorer.showMore(m.ids)}>Show more<span>{m.count}</span></button
				>
			{/each}

			{#if graphMode}
				{#each graphLines as l (l.key)}
					{#if l.icon && l.edge?.action}
						<span
							class="mark"
							style="transform: translate({l.icon.x}px, {l.icon.y}px); opacity: {l.ghost ? 0.2 : 1}"
						>
							<FindingTile
								kind={l.edge.action}
								severity={l.edge.severity}
								title={[l.edge.verb, l.edge.time === null ? '' : formatTime(l.edge.time)]
									.filter(Boolean)
									.join(' ')}
							/>
						</span>
					{/if}
				{/each}
			{/if}
		</div>
	</div>

	{#if !preview}
		{#if mode === 'list'}
			<div class="headers">
				{@render sorter('name', 'Process', 'left: 14px')}
				{#if roomy}{@render sorter('severity', 'Findings', `left: ${findingsX - 6}px`)}{/if}
				{@render sorter('time', 'First seen', `right: ${MARGIN - 6}px`)}
			</div>
		{/if}
		<label class="float search">
			<StrokeIcon path={UI_ICONS.search} />
			<input
				type="search"
				aria-label="Find a process"
				placeholder="Find a process"
				bind:value={explorer.query}
			/>
			{#if explorer.hits}
				<span>{explorer.hits.size} of {explorer.graph.nodes.length}</span>
			{/if}
		</label>
		<div class="corner" bind:this={legendRoot}>
			{#if mode === 'tree'}
				<div class="float" role="group" aria-label="Tree">
					<button
						type="button"
						class="control"
						title="Collapse all"
						aria-label="Collapse all"
						onclick={() => explorer.collapseAll()}><StrokeIcon path={UI_ICONS.foldAll} /></button
					>
					<button
						type="button"
						class="control"
						title="Expand all"
						aria-label="Expand all"
						onclick={() => explorer.expandAll()}><StrokeIcon path={UI_ICONS.unfoldAll} /></button
					>
				</div>
			{/if}
			<div class="float">
				<button
					type="button"
					class="control"
					title="What the icons mean"
					aria-label="What the icons mean"
					aria-expanded={legend}
					onclick={() => (legend = !legend)}><StrokeIcon path={UI_ICONS.info} /></button
				>
			</div>
			{#if legend}
				<div class="legend">
					<div>
						{#each LEGEND as kind (kind)}
							<span
								><span class="key"><StrokeIcon path={FINDING_ICONS[kind]} width={1.75} /></span
								>{FINDING_LABELS[kind]}</span
							>
						{/each}
					</div>
					<div class="muted">
						<span
							><svg width="20" height="8" viewBox="0 0 20 8" aria-hidden="true"
								><path d="M0 4h20" class="key-line" /></svg
							>Started</span
						>
						<span
							><svg width="20" height="8" viewBox="0 0 20 8" aria-hidden="true"
								><path d="M0 4h14" class="key-line act" /><path
									d="M20 4l-7-4v8z"
									class="key-head"
								/></svg
							>Acted on</span
						>
						<span
							><svg width="20" height="16" viewBox="-3 0 50 44" aria-hidden="true"
								><path d={HEXAGON} class="key-shape dashed" /></svg
							>Not from the sample</span
						>
						<span
							><svg width="20" height="16" viewBox="-3 0 50 44" aria-hidden="true"
								><path d={SQUARE} class="key-shape" /></svg
							>Network destination</span
						>
					</div>
				</div>
			{/if}
		</div>
		{#if graphMode}
			<div class="float zoom" role="group" aria-label="Zoom">
				<button
					type="button"
					class="control"
					title="Zoom out"
					aria-label="Zoom out"
					disabled={scale <= zooms[0] + 1e-6}
					onclick={zoomOut}><StrokeIcon path={UI_ICONS.minus} /></button
				>
				<button
					type="button"
					class="control"
					title="Zoom in"
					aria-label="Zoom in"
					disabled={scale >= zooms.at(-1)! - 1e-6}
					onclick={zoomIn}><StrokeIcon path={UI_ICONS.plus} /></button
				>
				<button
					type="button"
					class="control fit"
					title="Fit to view"
					aria-label="Fit to view"
					onclick={zoomFit}><StrokeIcon path={UI_ICONS.fit} /></button
				>
			</div>
		{/if}
	{/if}
</div>

<style>
	.view {
		--ease: cubic-bezier(0.3, 0.7, 0.2, 1);
		--hairline: color-mix(in srgb, var(--color-border) 60%, transparent);
		position: relative;
		min-width: 0;
		overflow: hidden;
		font-size: 12px;
		line-height: 16px;
	}
	.pannable {
		cursor: grab;
	}
	.dragging {
		cursor: grabbing;
		user-select: none;
	}
	.dots {
		position: absolute;
		inset: 0;
		background-image: radial-gradient(
			circle,
			color-mix(in srgb, var(--color-border) 45%, transparent) 1px,
			transparent 1.5px
		);
		background-position: 10px 10px;
		background-size: 24px 24px;
		transition: opacity 0.4s;
	}
	.view:not(.graph) .dots {
		opacity: 0;
	}
	.pane {
		position: absolute;
		inset: 0;
		overflow: clip;
	}
	.tree .pane,
	.list .pane {
		overflow: hidden auto;
		scrollbar-width: thin;
		scrollbar-color: var(--color-border) transparent;
	}
	/* Rows scroll away under the tools. */
	.tree .pane {
		clip-path: inset(56px 0 0 0);
	}
	.list .pane {
		clip-path: inset(84px 0 0 0);
	}
	.stage {
		position: absolute;
		left: 0;
		top: 0;
		transform-origin: 0 0;
		transition: transform 0.5s var(--ease);
	}
	.dragging .stage {
		transition: none;
	}

	/* A node is a point at the centre of its shape; the rest hangs off it. */
	.node {
		position: absolute;
		left: 0;
		top: 0;
		width: 0;
		height: 0;
		cursor: pointer;
		outline: none;
		transition:
			transform 0.55s var(--ease),
			opacity 0.25s;
	}
	.node.away {
		pointer-events: none;
	}
	.anchor {
		position: absolute;
		transform: translate(-50%, -50%);
		transition: filter 0.15s;
	}
	.node:hover > .anchor {
		filter: brightness(1.3);
	}
	.hit {
		position: absolute;
		top: -22px;
		height: 44px;
		transition: background-color 0.15s;
	}
	.node:hover .hit {
		background: var(--color-bg-secondary);
	}
	.node.selected .hit {
		background: var(--color-bg-tertiary);
	}
	.list .hit {
		box-shadow: inset 0 1px 0 var(--hairline);
	}
	.label {
		position: absolute;
		left: 0;
		top: 30px;
		display: flex;
		height: 18px;
		max-width: 176px;
		align-items: center;
		gap: 6px;
		transform: translateX(-50%);
		font-size: 13px;
		font-weight: 500;
		line-height: 18px;
		color: var(--color-text-primary);
		white-space: nowrap;
		transition: opacity 0.2s;
	}
	.name {
		min-width: 0;
		overflow: hidden;
		text-overflow: ellipsis;
	}
	.pid {
		flex-shrink: 0;
		font-size: 12px;
		font-weight: 400;
		color: var(--color-text-secondary);
		font-variant-numeric: tabular-nums;
	}
	.effects {
		position: absolute;
		left: 0;
		top: 52px;
		display: flex;
		height: 20px;
		align-items: center;
		gap: 4px;
		transform: translateX(-50%);
		color: var(--color-text-secondary);
		white-space: nowrap;
	}
	.tiles {
		display: inline-flex;
		flex-shrink: 0;
		gap: 4px;
	}
	.words {
		margin-left: 4px;
		overflow: hidden;
		text-overflow: ellipsis;
		font-size: 13px;
		color: var(--color-text-primary);
	}
	.muted {
		color: var(--color-text-secondary);
	}
	.right {
		position: absolute;
		top: -10px;
		display: flex;
		height: 20px;
		align-items: center;
		gap: 8px;
		transform: translateX(-100%);
		color: var(--color-text-secondary);
		white-space: nowrap;
		font-variant-numeric: tabular-nums;
	}
	.view:not(.graph) .label {
		left: 24px;
		top: -9px;
		transform: none;
	}
	.view:not(.graph) .effects {
		top: -10px;
		transform: none;
	}
	.list .tiles:not(.iconless) {
		width: 68px;
	}
	/* Words fade in once the shapes are on their way. */
	.graph .label,
	.graph .effects,
	.graph .more,
	.mark {
		animation: enter-graph 0.5s both;
	}
	.tree .label,
	.tree .effects,
	.tree .right,
	.tree .hit,
	.tree .more {
		animation: enter-tree 0.5s both;
	}
	.list .label,
	.list .effects,
	.list .right,
	.list .hit,
	.list .more,
	.headers {
		animation: enter-list 0.5s both;
	}
	@keyframes enter-graph {
		0%,
		40% {
			opacity: 0;
		}
	}
	@keyframes enter-tree {
		0%,
		40% {
			opacity: 0;
		}
	}
	@keyframes enter-list {
		0%,
		40% {
			opacity: 0;
		}
	}
	.quiet .name,
	.quiet .pid {
		opacity: 0.55;
	}
	.quiet:hover .name,
	.quiet:hover .pid {
		opacity: 0.85;
	}
	.quiet.selected .name,
	.quiet.selected .pid,
	.quiet:focus-visible .name {
		opacity: 1;
	}

	.tag,
	.count {
		display: inline-flex;
		flex-shrink: 0;
		height: 20px;
		align-items: center;
		border-radius: 6px;
		background: var(--color-bg-card);
		padding: 0 6px;
		font-size: 12px;
		font-weight: 500;
		color: var(--color-text-secondary);
	}
	.count {
		color: var(--color-text-primary);
		font-variant-numeric: tabular-nums;
		transition: background-color 0.15s;
	}
	.count:disabled {
		pointer-events: none;
	}
	.count:hover {
		background: var(--color-border);
	}
	.tool {
		display: inline-flex;
		flex-shrink: 0;
		width: 20px;
		height: 20px;
		align-items: center;
		justify-content: center;
		margin-left: -2px;
		border-radius: 6px;
		color: var(--color-text-secondary);
	}
	.tool:hover {
		background: var(--color-bg-card);
		color: var(--color-text-primary);
	}
	.fold :global(svg) {
		transition: transform 0.3s var(--ease);
	}
	.shut :global(svg) {
		transform: rotate(-90deg);
	}
	.more {
		position: absolute;
		left: 0;
		top: 0;
		display: inline-flex;
		height: 24px;
		align-items: center;
		justify-content: center;
		gap: 6px;
		border-radius: 6px;
		background: var(--color-bg-secondary);
		padding: 0 8px;
		font-weight: 500;
		color: var(--color-text-secondary);
		white-space: nowrap;
		transition:
			transform 0.55s var(--ease),
			background-color 0.15s,
			color 0.15s;
	}
	.graph .more {
		width: 104px;
	}
	.more:hover {
		background: var(--color-bg-card);
		color: var(--color-text-primary);
	}
	.more span {
		font-weight: 400;
		font-variant-numeric: tabular-nums;
		opacity: 0.7;
	}

	/* A solid line is "started", a dashed coloured one with an arrow "acted on". */
	.layer {
		position: absolute;
		left: 0;
		top: 0;
		overflow: visible;
		pointer-events: none;
		transition: opacity 0.35s 0.3s;
	}
	.layer.off {
		opacity: 0;
		transition: opacity 0.2s;
	}
	.line {
		--stroke: var(--proc-line);
	}
	.line path {
		fill: none;
		stroke: var(--stroke);
		stroke-width: 1.25;
		transition:
			stroke 0.3s,
			fill 0.3s,
			stroke-width 0.3s;
	}
	.line .head {
		fill: var(--stroke);
		stroke: none;
	}
	.line.act {
		--stroke: var(--color-text-secondary);
	}
	.line.act.malicious {
		--stroke: #d93f3f;
	}
	.line.act.suspicious {
		--stroke: #de900c;
	}
	.line.faint {
		--stroke: var(--proc-line-faint);
	}
	.line.hot {
		--stroke: var(--color-text-primary);
	}
	.line.hot.malicious {
		--stroke: #f87171;
	}
	.line.hot.suspicious {
		--stroke: #fbbf24;
	}
	.line.hot path:not(.head) {
		stroke-width: 1.5;
	}
	.line.ghost,
	.line.act.ghost {
		--stroke: var(--proc-line-ghost);
	}
	.graph .act .main {
		stroke-dasharray: 4 4;
	}
	.stub {
		stroke-dasharray: 4 3;
	}
	/* In the tree the trunk is a plain line; only the last part is the action. */
	.tree .act:not(.hot):not(.ghost) .main {
		stroke: var(--proc-line);
	}
	.tree .act.hot .main {
		stroke: var(--color-text-primary);
	}
	.graph .act.hot .main {
		animation: march 0.9s linear infinite;
	}
	.act.hot .stub {
		animation: march-stub 0.9s linear infinite;
	}
	@keyframes march {
		to {
			stroke-dashoffset: -8;
		}
	}
	@keyframes march-stub {
		to {
			stroke-dashoffset: -7;
		}
	}
	.mark {
		position: absolute;
		left: -10px;
		top: -10px;
		transition:
			transform 0.55s var(--ease),
			opacity 0.25s;
	}

	/* Tools over the view. */
	.float {
		display: flex;
		align-items: center;
		overflow: hidden;
		border: 1px solid var(--color-border);
		border-radius: 8px;
		background: var(--color-bg-secondary);
		color: var(--color-text-secondary);
	}
	.search {
		position: absolute;
		left: 12px;
		top: 12px;
		width: min(216px, calc(100% - 130px));
		height: 32px;
		gap: 8px;
		padding: 0 10px;
	}
	.search:focus-within {
		border-color: var(--color-accent);
	}
	.search input {
		min-width: 0;
		flex: 1;
		background: transparent;
		font-size: 13px;
		color: var(--color-text-primary);
		outline: none;
	}
	.search input::placeholder {
		color: var(--color-text-secondary);
	}
	.search input::-webkit-search-cancel-button {
		display: none;
	}
	.search span {
		flex-shrink: 0;
		font-variant-numeric: tabular-nums;
	}
	.corner {
		position: absolute;
		right: 12px;
		top: 12px;
		display: flex;
		gap: 8px;
	}
	.zoom {
		position: absolute;
		right: 12px;
		bottom: 12px;
	}
	.control {
		display: flex;
		width: 30px;
		height: 30px;
		align-items: center;
		justify-content: center;
		transition:
			background-color 0.15s,
			color 0.15s;
	}
	.control:hover:not(:disabled) {
		background: var(--color-bg-card);
		color: var(--color-text-primary);
	}
	.control:disabled {
		opacity: 0.35;
	}
	.fit {
		border-left: 1px solid var(--color-border);
	}
	.headers {
		position: absolute;
		left: 0;
		top: 50px;
		width: 100%;
		height: 34px;
	}
	.sorter {
		position: absolute;
		top: 5px;
		display: inline-flex;
		height: 24px;
		align-items: center;
		gap: 4px;
		border-radius: 6px;
		padding: 0 6px;
		color: var(--color-text-secondary);
		transition:
			background-color 0.15s,
			color 0.15s;
	}
	/* The arrow goes on the inside, so the word lines up with the times. */
	.sorter.end {
		flex-direction: row-reverse;
	}
	.sorter:hover {
		background: var(--color-bg-tertiary);
		color: var(--color-text-primary);
	}
	.sorter.on {
		color: var(--color-text-primary);
	}
	.sorter :global(svg) {
		opacity: 0;
		transition:
			transform 0.3s var(--ease),
			opacity 0.2s;
	}
	.sorter.on :global(svg) {
		opacity: 1;
	}
	.sorter.ascending :global(svg) {
		transform: rotate(180deg);
	}
	.control:focus-visible,
	.sorter:focus-visible,
	.tool:focus-visible,
	.count:focus-visible,
	.more:focus-visible {
		outline: 2px solid var(--color-accent);
		outline-offset: 1px;
	}
	.control:focus-visible {
		outline-offset: -2px;
	}

	.legend {
		position: absolute;
		right: 0;
		top: 38px;
		z-index: 2;
		width: 348px;
		border: 1px solid var(--color-border);
		border-radius: 12px;
		background: var(--color-bg-secondary);
		padding: 12px 14px;
		color: var(--color-text-primary);
		box-shadow:
			0 10px 15px -3px rgb(0 0 0 / 0.25),
			0 4px 6px -4px rgb(0 0 0 / 0.25);
		transform-origin: 100% 0;
		animation: pop 0.18s var(--ease);
	}
	@keyframes pop {
		from {
			opacity: 0;
			transform: scale(0.96) translateY(-4px);
		}
	}
	.legend > div {
		display: grid;
		grid-template-columns: 1fr 1fr;
		gap: 8px 16px;
	}
	.legend > div + div {
		margin-top: 12px;
		border-top: 1px solid var(--hairline);
		padding-top: 12px;
	}
	.legend > div > span {
		display: flex;
		align-items: center;
		gap: 8px;
	}
	.legend svg {
		flex-shrink: 0;
	}
	.key {
		display: inline-flex;
		width: 20px;
		height: 20px;
		flex-shrink: 0;
		align-items: center;
		justify-content: center;
		border-radius: 6px;
		background: var(--color-bg-card);
	}
	.key-line,
	.key-shape {
		fill: none;
		stroke: var(--color-text-secondary);
		stroke-width: 1.25;
	}
	.key-line.act {
		stroke: var(--color-error);
		stroke-dasharray: 4 3;
	}
	.key-head {
		fill: var(--color-error);
	}
	.key-shape {
		stroke-width: 3.5;
	}
	.key-shape.dashed {
		stroke-dasharray: 9 7;
	}

	@media (prefers-reduced-motion: reduce) {
		.view,
		.view * {
			transition: none !important;
			animation: none !important;
		}
	}
</style>
