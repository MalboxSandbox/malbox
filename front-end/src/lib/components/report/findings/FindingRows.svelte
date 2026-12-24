<script lang="ts">
	import { ICONS } from '#lib/report/findings/icons.ts';
	import { cutName, type FindingItem, type FindingSet } from '#lib/report/findings/item.ts';
	import type { Row } from '#lib/report/findings/rows.ts';
	import StrokeIcon from '../processes/StrokeIcon.svelte';
	import Copy from './Copy.svelte';
	import Glyph from './Glyph.svelte';
	import type { FindingState } from './state.svelte.ts';

	/** The rows of a finding component under their column names. */
	interface Props {
		set: FindingSet;
		view: FindingState;
		rows: Row[];
		selected: FindingItem | null;
		tree: boolean;
		onpick: (item: FindingItem) => void;
	}
	let { set, view, rows, selected, tree, onpick }: Props = $props();

	const mode = $derived(tree ? 'tree' : 'list');
	const columns = $derived(
		set.columns.filter((c) => (!c.view || c.view === mode) && !(c.roomy && selected))
	);
	const grid = $derived(
		[
			set.nameWidth[mode],
			...columns.map((c) => c.width),
			...(set.endLabel ? [`${set.endWidth}px`] : [])
		].join(' ')
	);
	const toggle = (key: string, open: boolean) => (view.open[key] = !open);
	const sorted = (id: string) =>
		view.sort === id ? (view.desc ? 'descending' : 'ascending') : undefined;
</script>

{#snippet guides(depth: number)}
	{#each { length: depth } as _, i (i)}<span class="guide"></span>{/each}
{/snippet}

{#snippet chevron(open: boolean)}
	<span class="chev" class:open><StrokeIcon path={ICONS.chevron} /></span>
{/snippet}

{#snippet head(id: string, label: string, end: boolean, wide: boolean)}
	{#if tree}
		<span class="th" class:end class:wide>{label}</span>
	{:else}
		<button
			type="button"
			class="th"
			class:end
			class:wide
			class:on={view.sort === id}
			aria-label="Sort by {label.toLowerCase()}{sorted(id) ? `, ${sorted(id)}` : ''}"
			onclick={() => view.sortBy(id)}
		>
			{label}
			<span class="arrow" class:desc={view.desc}><StrokeIcon path={ICONS.arrowUp} size={12} /></span
			>
		</button>
	{/if}
{/snippet}

<div class="rows {mode}" class:flat={set.flat} style="--columns: {grid}">
	<div class="thead">
		{@render head('name', set.nameLabel[mode], false, false)}
		{#each columns as c (c.id)}{@render head(c.id, c.label, !!c.end, !!c.wide)}{/each}
		{#if set.endLabel}{@render head('end', set.endLabel, true, false)}{/if}
	</div>
	{#each rows as row (row.key)}
		{#if row.type === 'item'}
			{@const { item } = row}
			{@const on = selected?.id === item.id}
			{@const name = item.lead || item.trail ? { head: item.name, tail: '' } : cutName(item.name)}
			<div class="row item" class:on class:dim={item.dim}>
				<span class="name">
					{@render guides(row.depth)}
					{#if row.open !== undefined}
						<button
							type="button"
							class="knob"
							aria-label="Contents of {item.name}"
							aria-expanded={row.open}
							onclick={() => toggle(row.key, !!row.open)}>{@render chevron(row.open)}</button
						>
					{/if}
					<button
						type="button"
						class="pick"
						data-finding={item.id}
						aria-pressed={on}
						title={[...item.path.map((s) => s.label), item.name].join('\\').length > 60
							? item.copy.split('\n')[0]
							: undefined}
						onclick={() => onpick(item)}
					>
						<span class="icon"
							><Glyph
								icon={item.icon}
								tone={item.tone}
								plain={set.flat}
								title={item.reason}
							/></span
						>
						{#if row.lead || item.lead}<span class="lead">{row.lead}{item.lead ?? ''}</span>{/if}
						<span class="text">{name.head}</span>{#if name.tail}<span class="tail">{name.tail}</span
							>{/if}
						{#if item.trail}<span class="trail">{item.trail}</span>{/if}
						{#if item.tag}<span class="pill tag">{item.tag}</span>{/if}
						{#if item.about && (tree || set.views.length === 1)}<span class="about"
								>{item.about}</span
							>{/if}
					</button>
				</span>
				{#each columns as c (c.id)}
					{@const cell =
						c.id === 'size' ? { head: item.size ?? '', faint: true } : item.cells[c.id]}
					<span
						class="cell"
						class:end={c.end}
						class:wide={c.wide}
						class:faint={cell?.faint}
						title={cell?.title}
					>
						<span class="text">{cell?.head ?? ''}</span>{#if cell?.tail}<span class="tail"
								>{cell.tail}</span
							>{/if}
						{#if cell?.note}<span class="note">{cell.note}</span>{/if}
					</span>
				{/each}
				{#if set.endLabel}<span class="time" title={item.endTitle}>{item.end}</span>{/if}
				<Copy class="quick" text={item.copy} label="Copy" size={13} skip />
			</div>
		{:else if row.type === 'folder'}
			<button
				type="button"
				class="row branch"
				class:dim={row.dim}
				aria-expanded={row.open}
				onclick={() => toggle(row.key, row.open)}
			>
				{@render guides(row.depth)}
				{@render chevron(row.open)}
				{#if row.part}
					{@const name = cutName(row.label)}
					<span class="icon"
						><Glyph icon={row.part.icon} shape={row.part.shape} tone={row.part.tone} /></span
					>
					<span class="text">{name.head}</span>{#if name.tail}<span class="tail">{name.tail}</span
						>{/if}
					{#if row.part.note}<span class="note">{row.part.note}</span>{/if}
				{:else}
					<span class="folder" class:hit={!row.open && row.hit}
						><StrokeIcon
							path={row.open ? ICONS.folderOpen : ICONS.folder}
							size={16}
							width={1.75}
						/></span
					>
					{#if row.lead}<span class="lead">{row.lead}</span>{/if}
					<span class="last">{row.label}</span>
				{/if}
				{#if row.count !== null}
					<span class="count" class:hit={!row.open && row.hit}>{row.count}</span>
				{/if}
				{#if row.tag}<span class="pill tag">{row.tag}</span>{/if}
				<span class="time far">{row.end}</span>
			</button>
		{:else if row.type === 'group'}
			<button
				type="button"
				class="row branch"
				class:apart={row.first}
				aria-expanded={row.open}
				onclick={() => toggle(row.key, row.open)}
			>
				{@render chevron(row.open)}
				{#if row.actor}
					<span class="icon"><Glyph shape={row.actor.shape} /></span>
				{/if}
				<span class="text">{row.label}</span>
				{#if row.actor?.pid}<span class="note">{row.actor.pid}</span>{/if}
				<span class="count far">{row.count}</span>
			</button>
		{:else}
			<div class="rest">
				{@render guides(row.depth)}
				<button type="button" class="more" onclick={() => (view.more[row.list] = row.next)}
					>Show {row.count} more</button
				>
			</div>
		{/if}
	{/each}
</div>

<style>
	.rows {
		--height: 34px;
	}
	.flat {
		--height: 32px;
	}
	.thead,
	.item {
		display: grid;
		grid-template-columns: var(--columns);
		align-items: center;
		column-gap: 16px;
		padding: 0 8px;
	}
	.thead {
		height: 32px;
	}
	.th {
		display: inline-flex;
		align-items: center;
		gap: 4px;
		min-width: 0;
		font-size: 12px;
		white-space: nowrap;
		color: var(--color-text-secondary);
	}
	button.th:hover,
	.th.on {
		color: var(--color-text-primary);
	}
	.th.end {
		flex-direction: row-reverse;
	}
	.arrow {
		opacity: 0;
	}
	.on .arrow {
		opacity: 1;
	}
	.arrow.desc {
		transform: rotate(180deg);
	}
	.row {
		position: relative;
		height: var(--height);
		border-radius: 8px;
	}
	.row:hover {
		background: var(--color-bg-secondary);
	}
	.row.on {
		--glyph-bg: var(--color-border);
		background: var(--color-bg-card);
	}
	.dim,
	.dim .cell,
	.dim .last {
		color: var(--color-text-secondary);
	}
	.branch {
		display: flex;
		align-items: center;
		width: 100%;
		padding: 0 8px;
		text-align: left;
	}
	.apart {
		margin-top: 8px;
	}
	.name,
	.pick {
		display: flex;
		align-items: center;
		min-width: 0;
		height: 100%;
		text-align: left;
	}
	/* The whole row picks the finding. */
	.pick::after {
		content: '';
		position: absolute;
		inset: 0;
		border-radius: 8px;
	}
	.pick:focus-visible {
		outline: 0 !important;
	}
	.pick:focus-visible::after {
		outline: 2px solid var(--color-accent);
		outline-offset: -2px;
	}
	.knob {
		position: relative;
		z-index: 1;
		display: inline-flex;
		align-items: center;
		height: 100%;
	}
	.guide {
		position: relative;
		flex-shrink: 0;
		align-self: stretch;
		width: 22px;
	}
	.guide::before {
		content: '';
		position: absolute;
		inset: 0 auto 0 7px;
		width: 1px;
		background: var(--hair);
	}
	.chev {
		display: inline-flex;
		margin-right: 6px;
		color: var(--color-text-secondary);
		transition: transform 0.15s;
	}
	.chev.open {
		transform: rotate(90deg);
	}
	.icon {
		display: inline-flex;
		flex-shrink: 0;
		margin-right: 8px;
	}
	.flat .item .icon {
		margin-right: 10px;
	}
	.folder {
		display: inline-flex;
		flex-shrink: 0;
		justify-content: center;
		width: 24px;
		margin-right: 8px;
		color: var(--color-text-secondary);
	}
	.lead,
	.text,
	.last,
	.trail,
	.about {
		min-width: 0;
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: pre;
	}
	.lead {
		flex: 0 100000 auto;
		color: var(--color-text-secondary);
	}
	.item .lead + .text {
		flex-shrink: 1;
	}
	.last {
		font-weight: 500;
	}
	.trail {
		flex: 0 100 auto;
		color: var(--color-text-secondary);
	}
	.tail {
		flex-shrink: 0;
		max-width: 75%;
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: pre;
	}
	.about {
		flex: 0 1000 auto;
		margin-left: 10px;
		font-size: 12px;
		color: var(--color-text-secondary);
	}
	.note,
	.count {
		flex-shrink: 0;
		margin-left: 6px;
		font-size: 12px;
		font-variant-numeric: tabular-nums;
		color: var(--color-text-secondary);
	}
	.count {
		margin-left: 8px;
	}
	.hit {
		color: #fca5a5;
	}
	.tag {
		margin-left: 8px;
	}
	.far {
		margin-left: auto;
		padding-left: 12px;
	}
	.cell {
		display: flex;
		align-items: baseline;
		min-width: 0;
	}
	.cell.end {
		justify-content: flex-end;
		font-variant-numeric: tabular-nums;
	}
	.faint {
		color: var(--color-text-secondary);
	}
	.time {
		flex-shrink: 0;
		font-size: 12px;
		text-align: right;
		font-variant-numeric: tabular-nums;
		color: var(--color-text-secondary);
	}
	.row :global(.quick) {
		position: absolute;
		right: 4px;
		top: calc((var(--height) - 24px) / 2);
		z-index: 1;
		display: inline-flex;
		align-items: center;
		justify-content: center;
		width: 24px;
		height: 24px;
		border-radius: 6px;
		background: var(--color-bg-card);
		color: var(--color-text-secondary);
		opacity: 0;
	}
	.row.on :global(.quick) {
		background: var(--color-border);
	}
	.row :global(.quick:hover) {
		color: var(--color-text-primary);
	}
	.row:hover :global(.quick) {
		opacity: 1;
	}
	.rest {
		display: flex;
		align-items: center;
		height: 32px;
		padding-left: 8px;
	}
	.more {
		height: 32px;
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
	@media (hover: hover) {
		@container (min-width: 641px) {
			.item:hover .time {
				visibility: hidden;
			}
		}
	}
	@media (hover: none) {
		.row :global(.quick) {
			display: none;
		}
	}
	@media (prefers-reduced-motion: reduce) {
		.chev {
			transition: none;
		}
	}
	/* Nothing is selected yet where the details do not fit beside the list. */
	@container (max-width: 819px) {
		:global(.auto) .row.on {
			--glyph-bg: var(--color-bg-tertiary);
			background: none;
		}
	}
	@container (max-width: 640px) {
		.thead,
		.wide,
		.about,
		.row :global(.quick) {
			display: none;
		}
		.guide {
			width: 14px;
		}
		.item {
			grid-template-columns: minmax(0, 1fr) auto;
			column-gap: 10px;
		}
		.tree .item:has(.cell:not(.wide)) {
			grid-template-columns: minmax(0, 1.5fr) minmax(0, 1fr) auto;
		}
		/* A list row wraps: the name and time, then each column under it. */
		.list .item {
			height: auto;
			padding: 7px 8px;
		}
		.list .name {
			height: 20px;
		}
		.list .cell {
			grid-row: 2;
			grid-column: 1 / -1;
			padding-left: 32px;
			font-size: 12px;
		}
		.list .cell ~ .cell {
			grid-row: auto;
		}
		.list .time {
			grid-row: 1;
			grid-column: 2;
		}
		.list.flat .cell {
			padding-left: 24px;
		}
	}
</style>
