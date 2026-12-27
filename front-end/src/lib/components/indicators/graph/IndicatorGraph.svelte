<script lang="ts">
	import { truncateMiddle } from '#lib/api/format.ts';
	import StrokeIcon from '#lib/components/report/processes/StrokeIcon.svelte';
	import { UI_ICONS } from '#lib/components/report/processes/icons.ts';
	import { toasts } from '#lib/stores/toasts.svelte.ts';
	import {
		COMMON_ICON,
		SOURCES,
		SOURCE_ORDER,
		type Source
	} from '#lib/indicators/graph/catalog.ts';
	import { expand, type Expansion } from '#lib/indicators/graph/expand.ts';
	import { place, type Point } from '#lib/indicators/graph/layout.ts';
	import {
		collapse,
		mergeGroups,
		type Graph,
		type GraphNode,
		type Group
	} from '#lib/indicators/graph/model.ts';
	import { SvelteMap, SvelteSet } from 'svelte/reactivity';
	import GraphPanel from './GraphPanel.svelte';
	import NodeShape from './NodeShape.svelte';

	/**
	 * The indicator graph: the centre, one labelled pill per kind of link, members
	 * fanned behind it. + on a node adds its groups; right-click picks kinds. The
	 * Links menu in the corner filters by how we know a link, and weak links.
	 */
	interface Props {
		graph: Graph;
		height?: number;
	}
	let { graph: initial, height = 640 }: Props = $props();

	/** Members drawn per group before Show more, around the centre and further out. */
	const CAP_TOP = 12;
	const CAP_OUT = 8;
	const MORE = 8;
	const ICON = {
		filter: 'M3 6h18 M7 12h10 M10 18h4',
		undo: 'M9 14 4 9l5-5 M4 9h10.5a5.5 5.5 0 0 1 5.5 5.5a5.5 5.5 0 0 1-5.5 5.5H11',
		check: 'M20 6 9 17l-5-5',
		ext: 'M7 7h10v10 M7 17 17 7'
	};

	// Everything resets when the page gives another graph.
	let graph = $derived(initial);
	let selected = $derived(initial.centre);
	const caps = $derived.by(() => {
		void initial;
		return new SvelteMap<string, number>();
	});
	const hide = new SvelteSet<Source>();
	let noWeak = $state(false);
	let filterOpen = $state(false);
	let menu = $state<string | null>(null);
	let busy = $state<string | null>(null);
	// What expanding found, per node; a new graph starts afresh.
	const cache = $derived.by(() => {
		void initial;
		return {
			found: new SvelteMap<string, Expansion | 'error'>(),
			loading: new SvelteMap<string, Promise<Expansion>>()
		};
	});

	const cap = (g: Group) => caps.get(g.id) ?? (g.parent === graph.centre ? CAP_TOP : CAP_OUT);
	const sourceOf = (g: Group): Source => (g.common ? 'run' : g.source);

	/** Groups whose parent is drawn, with `filtered` deciding whether filters apply. */
	function reachable(filtered: boolean): Group[] {
		// eslint-disable-next-line svelte/prefer-svelte-reactivity -- local computation variable
		const on = new Set([graph.centre]);
		const out: Group[] = [];
		for (const g of graph.groups) {
			if (!on.has(g.parent)) continue;
			if (filtered && (hide.has(sourceOf(g)) || (noWeak && g.strength === 'weak'))) continue;
			out.push(g);
			for (const m of g.members.slice(0, cap(g))) on.add(m.id);
		}
		return out;
	}
	const visible = $derived(reachable(true));
	const everything = $derived(reachable(false));
	const placement = $derived(
		place(graph, visible, (g) => g.members.slice(0, cap(g)).map((m) => m.id))
	);
	const sel = $derived(
		placement.nodes.has(selected) || visible.some((g) => g.id === selected)
			? selected
			: graph.centre
	);

	// ---- the Links menu ----
	const HIDE_NAME: Record<Source, string> = {
		run: 'links seen in a run',
		file: 'links in the file',
		connector: 'links from connectors',
		computed: 'computed links',
		report: 'links from reports'
	};
	const drawnIn = (gs: Group[]) => gs.reduce((n, g) => n + Math.min(cap(g), g.members.length), 0);
	const linkRows = $derived(
		SOURCE_ORDER.filter((s) => everything.some((g) => sourceOf(g) === s)).map((s) => ({
			source: s,
			n: drawnIn(everything.filter((g) => sourceOf(g) === s))
		}))
	);
	const weakCount = $derived(drawnIn(everything.filter((g) => g.strength === 'weak')));
	const total = $derived(drawnIn(everything));
	const drawn = $derived(drawnIn(visible));
	const hiding = $derived([
		...SOURCE_ORDER.filter((s) => hide.has(s)).map((s) => HIDE_NAME[s]),
		...(noWeak ? ['weak links'] : [])
	]);
	const andList = (a: string[]) =>
		a.length < 2 ? a.join('') : `${a.slice(0, -1).join(', ')} and ${a.at(-1)}`;
	function toggleSource(s: Source) {
		if (hide.has(s)) hide.delete(s);
		else hide.add(s);
	}
	function showAll() {
		hide.clear();
		noWeak = false;
	}

	// ---- expanding ----
	const expandable = (n: GraphNode) =>
		n.id !== graph.centre && (n.type === 'sample' ? !!n.sha256 : !!n.kind);
	const isExpanded = (id: string) => graph.groups.some((g) => g.parent === id);

	function load(id: string): Promise<Expansion> {
		const { found, loading } = cache;
		let p = loading.get(id);
		if (!p) {
			const node = graph.nodes.get(id)!;
			p = expand(fetch, graph, node);
			loading.set(id, p);
			p.then(
				(e) => found.set(id, e),
				() => {
					loading.delete(id);
					found.set(id, 'error');
				}
			);
		}
		return p;
	}

	async function toggleExpand(id: string) {
		menu = null;
		filterOpen = false;
		selected = id;
		if (isExpanded(id)) {
			graph = collapse(graph, id);
			return;
		}
		busy = id;
		try {
			const e = await load(id);
			const next = mergeGroups(graph, e.groups, e.nodes);
			if (next.groups.length === graph.groups.length) {
				toasts.push({
					kind: 'info',
					message: e.groups.length
						? 'Everything linked to it is on the graph.'
						: 'Nothing more is linked to it.'
				});
				return;
			}
			graph = next;
		} catch {
			toasts.push({ kind: 'error', message: 'Could not load its links.' });
		} finally {
			busy = null;
		}
	}

	function toggleKind(g: Group, e: Expansion) {
		if (graph.groups.some((x) => x.id === g.id)) {
			const without = { ...graph, groups: graph.groups.filter((x) => x.id !== g.id) };
			// Groups of its members go with it.
			graph = g.members.reduce((acc, m) => collapse(acc, m.id), without);
		} else graph = mergeGroups(graph, [g], e.nodes);
	}

	function openMenu(ev: MouseEvent, id: string) {
		ev.preventDefault();
		filterOpen = false;
		selected = id;
		const node = graph.nodes.get(id);
		if (!node || !expandable(node)) return;
		menu = id;
		void load(id).catch(() => {});
	}
	const menuState = $derived(menu ? cache.found.get(menu) : undefined);
	const menuRows = $derived.by(() => {
		if (!menuState || menuState === 'error') return [];
		// A kind whose members are all drawn elsewhere would add nothing.
		// eslint-disable-next-line svelte/prefer-svelte-reactivity -- local computation variable
		const drawn = new Set(graph.groups.flatMap((g) => g.members.map((m) => m.id)));
		drawn.add(graph.centre);
		const on = new Set(graph.groups.map((g) => g.id));
		const useful = menuState.groups.filter(
			(g) => on.has(g.id) || g.members.some((m) => !drawn.has(m.id))
		);
		return SOURCE_ORDER.map((s) => ({
			source: s,
			groups: useful.filter((g) => sourceOf(g) === s)
		})).filter((r) => r.groups.length);
	});

	// ---- view: fit, zoom, pan ----
	let width = $state(0);
	let zoom = $state<number | null>(null);
	let pan = $state.raw<Point>({ x: 0, y: 0 });
	let dragging = $state(false);
	const fit = $derived(
		width
			? Math.max(
					0.3,
					Math.min(1, (width - 48) / placement.bounds.w, (height - 72) / placement.bounds.h)
				)
			: 1
	);
	const zooms = $derived([...(fit < 1 ? [fit] : []), 1, 1.4, 1.9]);
	const scale = $derived(zoom ?? fit);
	const tx = $derived(width / 2 - (placement.bounds.x + placement.bounds.w / 2) * scale + pan.x);
	const ty = $derived(height / 2 - (placement.bounds.y + placement.bounds.h / 2) * scale + pan.y);
	const zoomIn = () => (zoom = zooms.find((z) => z > scale + 1e-6) ?? scale);
	const zoomOut = () => (zoom = zooms.findLast((z) => z < scale - 1e-6) ?? scale);
	function reset() {
		zoom = null;
		pan = { x: 0, y: 0 };
		graph = initial;
		selected = initial.centre;
		caps.clear();
		showAll();
		menu = null;
		filterOpen = false;
	}
	function fitView() {
		zoom = null;
		pan = { x: 0, y: 0 };
	}

	function startPan(e: PointerEvent) {
		if (e.button !== 0 || (e.target as HTMLElement).closest('button, a, .pop, .tools')) return;
		menu = null;
		filterOpen = false;
		const view = e.currentTarget as HTMLElement;
		const from = { x: e.clientX - pan.x, y: e.clientY - pan.y };
		let moved = false;
		view.setPointerCapture(e.pointerId);
		const move = (m: PointerEvent) => {
			if (!moved && Math.hypot(m.clientX - e.clientX, m.clientY - e.clientY) < 3) return;
			moved = true;
			dragging = true;
			pan = { x: m.clientX - from.x, y: m.clientY - from.y };
		};
		const stop = () => {
			dragging = false;
			view.removeEventListener('pointermove', move);
			view.removeEventListener('lostpointercapture', stop);
		};
		view.addEventListener('pointermove', move);
		view.addEventListener('lostpointercapture', stop);
	}

	function onkey(e: KeyboardEvent) {
		if (e.key === 'Escape') {
			menu = null;
			filterOpen = false;
		}
	}

	// ---- drawing ----
	const groupOf = $derived(
		new Map(visible.flatMap((g) => g.members.slice(0, cap(g)).map((m) => [m.id, g] as const)))
	);
	const selGroup = $derived(visible.find((g) => g.id === sel));
	/** Whether an edge touches the selection. */
	function lit(group: string, member: string | undefined, type: 'spoke' | 'member'): boolean {
		if (selGroup) return group === selGroup.id;
		const g = visible.find((x) => x.id === group)!;
		if (type === 'member') return member === sel || g.parent === sel;
		return g.parent === sel || groupOf.get(sel)?.id === group;
	}
	const menuAt = $derived.by(() => {
		if (!menu) return null;
		const p = placement.nodes.get(menu);
		if (!p) return null;
		const x = tx + p.x * scale;
		const y = ty + p.y * scale;
		const h = 44 + menuRows.reduce((n, r) => n + 28 + r.groups.length * 32, 0) + 46;
		return {
			left: x + 300 > width ? x - 296 : x + 22,
			top: Math.max(12, Math.min(y - 24, height - h - 12))
		};
	});
	const shortName = (s: string) => truncateMiddle(s, 22);
	const ariaOf = (n: GraphNode) =>
		`${n.tag} ${n.label}${n.verdict && n.verdict !== 'unknown' ? ', ' + n.verdict : ''}`;
</script>

<svelte:window onkeydown={onkey} />

<div class="graph" style="height: {height}px">
	<div
		class="view"
		class:dragging
		bind:clientWidth={width}
		onpointerdown={startPan}
		role="presentation"
	>
		<div class="stage" style="transform: translate({tx}px, {ty}px) scale({scale})">
			<svg class="edges" width="1" height="1" aria-hidden="true">
				{#each placement.edges as e (e.id)}
					{@const g = visible.find((x) => x.id === e.group)!}
					<path
						d="M{e.a.x} {e.a.y}L{e.b.x} {e.b.y}"
						class="{e.type} {g.strength}"
						class:on={lit(e.group, e.member, e.type)}
					/>
				{/each}
			</svg>
			{#each visible as g (g.id)}
				{@const p = placement.pills.get(g.id)!}
				<button
					type="button"
					class="pill {g.strength}"
					class:common={g.common}
					class:sel={sel === g.id}
					style="left: {p.x}px; top: {p.y}px"
					aria-pressed={sel === g.id}
					aria-label="{g.label}, {p.count}, {g.common
						? 'common infrastructure'
						: SOURCES[g.source].label.toLowerCase()}, {g.strength}"
					onclick={() => (selected = g.id)}
				>
					<StrokeIcon
						path={g.common ? COMMON_ICON : SOURCES[g.source].icon}
						size={13}
					/>{g.label}<span class="n">{p.count}</span>
				</button>
			{/each}
			{#each [...placement.nodes] as [id, p] (id)}
				{@const n = graph.nodes.get(id)!}
				{@const centre = id === graph.centre}
				{@const quiet = groupOf.get(id)?.members.find((m) => m.id === id)?.quiet ?? false}
				<button
					type="button"
					class="gnode"
					class:centre
					class:lab={centre || sel === id}
					style="left: {p.x}px; top: {p.y}px"
					aria-label={ariaOf(n)}
					aria-pressed={sel === id}
					onclick={() => (selected = id)}
					oncontextmenu={(e) => openMenu(e, id)}
				>
					<NodeShape
						type={n.type}
						glyph={n.glyph}
						verdict={n.verdict}
						size={centre ? 'centre' : 'node'}
						selected={sel === id}
						{quiet}
					/>
					<span class="nm">{shortName(n.label)}</span>
				</button>
				{#if expandable(n)}
					{@const open = isExpanded(id)}
					<button
						type="button"
						class="xh"
						class:show={sel === id || busy === id}
						style="left: {p.x + 16}px; top: {p.y - 16}px"
						aria-label="{open ? 'Collapse' : 'Expand'} {n.label}"
						title="{open ? 'Collapse' : 'Expand'} {n.label}"
						disabled={busy === id}
						onclick={() => toggleExpand(id)}
						><StrokeIcon path={open ? UI_ICONS.minus : UI_ICONS.plus} size={12} /></button
					>
				{/if}
			{/each}
		</div>

		{#if menu && menuAt}
			{@const node = graph.nodes.get(menu)!}
			<div
				class="pop"
				role="menu"
				aria-label="Expand {node.label}"
				style="left: {menuAt.left}px; top: {menuAt.top}px"
			>
				<div class="pt">Expand {shortName(node.label)}</div>
				{#if menuState === undefined}
					<div class="ms">Looking…</div>
				{:else if menuState === 'error'}
					<div class="ms">Could not load its links.</div>
				{:else if menuRows.length === 0}
					<div class="ms">
						{menuState.groups.length
							? 'Everything linked to it is on the graph.'
							: 'Nothing more is linked to it.'}
					</div>
				{:else}
					{#each menuRows as r (r.source)}
						<div class="ms">
							<StrokeIcon path={SOURCES[r.source].icon} size={13} />{SOURCES[r.source].label}
						</div>
						{#each r.groups as g (g.id)}
							{@const on = graph.groups.some((x) => x.id === g.id)}
							<button
								type="button"
								class="mi"
								role="menuitemcheckbox"
								aria-checked={on}
								onclick={() => toggleKind(g, menuState)}
							>
								<span class="k"
									>{#if on}<StrokeIcon path={ICON.check} />{/if}</span
								>{g.label}<span class="n">{g.total.toLocaleString('en-US')}</span>
							</button>
						{/each}
					{/each}
				{/if}
				<div class="msep"></div>
				<a class="mi" role="menuitem" href={node.href}
					><span class="k"><StrokeIcon path={ICON.ext} /></span>Open its page</a
				>
			</div>
		{/if}

		{#if filterOpen}
			<div class="pop links" role="menu" aria-label="Show links">
				<div class="pt">Show links</div>
				{#each linkRows as r (r.source)}
					{@const on = !hide.has(r.source)}
					<button
						type="button"
						class="mi"
						class:off={!on}
						role="menuitemcheckbox"
						aria-checked={on}
						onclick={() => toggleSource(r.source)}
					>
						<span class="k"
							>{#if on}<StrokeIcon path={ICON.check} />{/if}</span
						><span class="si"><StrokeIcon path={SOURCES[r.source].icon} /></span>{SOURCES[r.source]
							.label}<span class="n">{r.n}</span>
					</button>
				{/each}
				{#if weakCount}
					<div class="msep"></div>
					<button
						type="button"
						class="mi"
						class:off={noWeak}
						role="menuitemcheckbox"
						aria-checked={!noWeak}
						onclick={() => (noWeak = !noWeak)}
					>
						<span class="k"
							>{#if !noWeak}<StrokeIcon path={ICON.check} />{/if}</span
						><span class="si"
							><svg width="16" height="14" viewBox="0 0 16 14" aria-hidden="true"
								><path
									d="M0 7h16"
									stroke="currentColor"
									stroke-width="1.5"
									stroke-dasharray="6 4"
								/></svg
							></span
						>Weak links<span class="n">{weakCount}</span>
					</button>
				{/if}
				{#if hiding.length}
					<div class="msep"></div>
					<button type="button" class="mi" onclick={showAll}
						><span class="k"><StrokeIcon path={ICON.undo} /></span>Show all</button
					>
				{/if}
			</div>
		{/if}

		<p class="hint">
			{#if hiding.length}
				Hiding {andList(hiding)}.<button type="button" class="lk" onclick={showAll}>Show all</button
				>
			{:else}
				+ on a node expands it. Right-click to pick kinds.
			{/if}
		</p>

		<div class="tools" role="toolbar" aria-label="Graph">
			<button
				type="button"
				class="tb"
				class:open={filterOpen}
				aria-haspopup="menu"
				aria-expanded={filterOpen}
				onclick={() => {
					filterOpen = !filterOpen;
					menu = null;
				}}
				><StrokeIcon path={ICON.filter} />Links
				<span class="n">{hiding.length ? `${drawn} of ${total}` : total}</span></button
			>
			<span class="sep"></span>
			<button
				type="button"
				class="ib"
				aria-label="Zoom out"
				title="Zoom out"
				disabled={scale <= zooms[0] + 1e-6}
				onclick={zoomOut}><StrokeIcon path={UI_ICONS.minus} /></button
			>
			<button
				type="button"
				class="ib"
				aria-label="Zoom in"
				title="Zoom in"
				disabled={scale >= zooms.at(-1)! - 1e-6}
				onclick={zoomIn}><StrokeIcon path={UI_ICONS.plus} /></button
			>
			<button
				type="button"
				class="ib"
				aria-label="Fit to view"
				title="Fit to view"
				onclick={fitView}><StrokeIcon path={UI_ICONS.fit} /></button
			>
			<span class="sep"></span>
			<button type="button" class="ib" aria-label="Reset view" title="Reset view" onclick={reset}
				><StrokeIcon path={ICON.undo} /></button
			>
		</div>
	</div>

	<GraphPanel
		{graph}
		selected={sel}
		shown={cap}
		onpick={(id) => (selected = id)}
		onmore={(g) => caps.set(g.id, cap(g) + MORE)}
	/>
</div>

<style>
	.graph {
		--hairline: color-mix(in srgb, var(--color-border) 60%, transparent);
		--line: color-mix(in srgb, var(--color-text-secondary) 60%, var(--color-bg-primary));
		display: grid;
		grid-template-columns: minmax(0, 1fr) 320px;
		overflow: hidden;
		border: 1px solid var(--hairline);
		border-radius: 12px;
	}
	.graph > :global(.panel) {
		border-left: 1px solid var(--hairline);
	}
	.view {
		position: relative;
		overflow: hidden;
		background-image: radial-gradient(
			color-mix(in srgb, var(--color-border) 45%, transparent) 1px,
			transparent 1px
		);
		background-size: 20px 20px;
		cursor: grab;
		user-select: none;
	}
	.dragging {
		cursor: grabbing;
	}
	.stage {
		position: absolute;
		left: 0;
		top: 0;
		transform-origin: 0 0;
	}
	.edges {
		position: absolute;
		left: 0;
		top: 0;
		overflow: visible;
		pointer-events: none;
	}
	.edges path {
		fill: none;
		stroke: var(--line);
		stroke-width: 1.25;
		transition: stroke 0.15s;
	}
	.edges .member {
		stroke: color-mix(in srgb, var(--line) 55%, transparent);
	}
	.edges .strong {
		stroke: rgba(196, 199, 209, 0.7);
		stroke-width: 1.75;
	}
	.edges .member.strong {
		stroke: rgba(196, 199, 209, 0.42);
	}
	.edges .weak {
		stroke: rgba(138, 143, 148, 0.42);
		stroke-width: 1;
		stroke-dasharray: 4 4;
	}
	.edges .member.weak {
		stroke: rgba(138, 143, 148, 0.24);
		stroke-dasharray: 3 3;
	}
	.edges .on {
		stroke: color-mix(in srgb, var(--color-text-primary) 70%, transparent);
		stroke-dasharray: none;
	}

	.pill {
		position: absolute;
		display: inline-flex;
		height: 24px;
		box-sizing: border-box;
		align-items: center;
		gap: 6px;
		padding: 0 9px 0 8px;
		border: 1px solid var(--color-border);
		border-radius: 7px;
		background: var(--color-bg-secondary);
		font: inherit;
		font-size: 12px;
		font-weight: 500;
		color: var(--color-text-primary);
		white-space: nowrap;
		transform: translate(-50%, -50%);
		cursor: pointer;
		z-index: 1;
	}
	.pill :global(svg) {
		color: var(--color-text-secondary);
	}
	.pill .n {
		margin-left: 2px;
		font-weight: 400;
		color: var(--color-text-secondary);
		font-variant-numeric: tabular-nums;
	}
	.pill:hover {
		background: var(--color-bg-tertiary);
	}
	.pill.weak {
		border-style: dashed;
		color: #c7c9d1;
	}
	.pill.common {
		background: #141417;
		color: var(--color-text-secondary);
	}
	.pill.sel {
		border: 1px solid var(--color-accent);
		color: var(--color-text-primary);
	}
	.pill:focus-visible {
		outline: 2px solid var(--color-accent-hover);
		outline-offset: 2px;
	}

	.gnode {
		position: absolute;
		display: flex;
		width: 28px;
		flex-direction: column;
		align-items: center;
		margin: -14px 0 0 -14px;
		padding: 0;
		border: 0;
		background: none;
		font: inherit;
		color: var(--color-text-primary);
		cursor: pointer;
		z-index: 2;
	}
	.gnode.centre {
		width: 40px;
		margin: -20px 0 0 -20px;
	}
	.gnode:focus-visible {
		outline: none;
	}
	.nm {
		position: absolute;
		top: 100%;
		left: 50%;
		display: none;
		max-width: 180px;
		margin-top: 4px;
		overflow: hidden;
		font-size: 12px;
		line-height: 16px;
		text-overflow: ellipsis;
		white-space: nowrap;
		transform: translateX(-50%);
		pointer-events: none;
		text-shadow:
			0 0 3px var(--color-bg-primary),
			0 0 3px var(--color-bg-primary);
	}
	.lab .nm,
	.gnode:hover .nm,
	.gnode:focus-visible .nm {
		display: block;
	}
	.gnode:hover {
		z-index: 4;
	}

	.xh {
		position: absolute;
		z-index: 5;
		display: inline-flex;
		width: 18px;
		height: 18px;
		align-items: center;
		justify-content: center;
		margin: -9px 0 0 -9px;
		padding: 0;
		border: 1px solid var(--color-border);
		border-radius: 6px;
		background: var(--color-bg-secondary);
		color: #c7c9d1;
		cursor: pointer;
		opacity: 0;
		pointer-events: none;
		transition: opacity 0.12s;
	}
	:global(.gnode:hover) + .xh,
	.xh:hover,
	.xh:focus-visible,
	.xh.show {
		opacity: 1;
		pointer-events: auto;
	}
	.xh:hover {
		border-color: #4a4d57;
		background: var(--color-bg-card);
		color: var(--color-text-primary);
	}
	.xh:disabled {
		cursor: progress;
	}

	.tools {
		position: absolute;
		right: 12px;
		bottom: 12px;
		display: flex;
		align-items: center;
		gap: 2px;
		padding: 3px;
		border: 1px solid var(--color-border);
		border-radius: 10px;
		background: var(--color-bg-secondary);
		cursor: default;
	}
	.tb,
	.ib {
		display: inline-flex;
		height: 28px;
		align-items: center;
		border: 0;
		border-radius: 7px;
		background: transparent;
		font: inherit;
		color: var(--color-text-secondary);
		cursor: pointer;
	}
	.tb {
		gap: 6px;
		padding: 0 8px 0 7px;
		font-size: 12px;
		font-weight: 500;
		color: #c7c9d1;
		white-space: nowrap;
	}
	.tb .n {
		font-weight: 400;
		color: var(--color-text-secondary);
		font-variant-numeric: tabular-nums;
	}
	.ib {
		width: 28px;
		justify-content: center;
		padding: 0;
	}
	.tb:hover,
	.tb.open,
	.ib:hover:not(:disabled) {
		background: var(--color-bg-card);
		color: var(--color-text-primary);
	}
	.ib:disabled {
		opacity: 0.4;
		cursor: default;
	}
	.sep {
		width: 1px;
		height: 16px;
		margin: 0 3px;
		background: var(--color-border);
	}
	.hint {
		position: absolute;
		left: 16px;
		bottom: 20px;
		margin: 0;
		font-size: 12px;
		line-height: 16px;
		color: var(--color-text-secondary);
		pointer-events: none;
	}
	.lk {
		margin-left: 6px;
		padding: 0;
		border: 0;
		background: none;
		font: inherit;
		font-weight: 500;
		color: var(--color-text-primary);
		cursor: pointer;
		pointer-events: auto;
	}

	.pop {
		position: absolute;
		z-index: 10;
		width: 280px;
		box-sizing: border-box;
		padding: 6px;
		border: 1px solid var(--color-border);
		border-radius: 12px;
		background: var(--color-bg-secondary);
		box-shadow:
			0 10px 15px -3px rgba(0, 0, 0, 0.25),
			0 4px 6px -4px rgba(0, 0, 0, 0.25);
		cursor: default;
	}
	.pop.links {
		right: 12px;
		bottom: 54px;
		width: 240px;
	}
	.pt {
		padding: 6px 10px 2px;
		overflow: hidden;
		font-size: 12px;
		color: var(--color-text-secondary);
		text-overflow: ellipsis;
		white-space: nowrap;
	}
	.ms {
		display: flex;
		align-items: center;
		gap: 8px;
		padding: 8px 10px 4px;
		font-size: 12px;
		line-height: 16px;
		color: var(--color-text-secondary);
	}
	.mi {
		display: flex;
		width: 100%;
		min-height: 32px;
		box-sizing: border-box;
		align-items: center;
		gap: 10px;
		padding: 0 10px;
		border: 0;
		border-radius: 8px;
		background: transparent;
		font: inherit;
		font-size: 13px;
		color: var(--color-text-primary);
		text-align: left;
		text-decoration: none;
		cursor: pointer;
	}
	.mi:hover {
		background: var(--color-bg-card);
	}
	.mi.off {
		color: var(--color-text-secondary);
	}
	.mi .k,
	.mi .si {
		display: inline-flex;
		width: 16px;
		flex-shrink: 0;
		justify-content: center;
		color: var(--color-text-secondary);
	}
	.mi .n {
		margin-left: auto;
		font-size: 12px;
		color: var(--color-text-secondary);
		font-variant-numeric: tabular-nums;
	}
	.msep {
		height: 1px;
		margin: 6px -6px;
		background: var(--color-border);
	}
	@media (prefers-reduced-motion: reduce) {
		.edges path,
		.xh {
			transition: none;
		}
	}
</style>
