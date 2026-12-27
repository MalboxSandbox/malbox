<script lang="ts">
	import VerdictPill from '#lib/components/search/VerdictPill.svelte';
	import StrokeIcon from '#lib/components/report/processes/StrokeIcon.svelte';
	import { COMMON_ICON, SOURCES } from '#lib/indicators/graph/catalog.ts';
	import type { Graph, Group, Member } from '#lib/indicators/graph/model.ts';
	import { SvelteSet } from 'svelte/reactivity';
	import NodeShape from './NodeShape.svelte';

	/**
	 * The side panel. A node: what it is, one line for its link, then its evidence by
	 * type, each row opening to its distinct values. A group: its members, ranked.
	 */
	interface Props {
		graph: Graph;
		/** The selected node or group id. */
		selected: string;
		/** Members drawn per group. */
		shown: (g: Group) => number;
		onpick: (id: string) => void;
		onmore: (g: Group) => void;
	}
	let { graph, selected, shown, onpick, onmore }: Props = $props();

	const STRENGTH = { strong: 'Strong', normal: 'Normal', weak: 'Weak' } as const;
	const CHEV = 'm9 18 6-6-6-6';
	const CHEV_OPEN = 'm6 9 6 6 6-6';

	const group = $derived(graph.groups.find((g) => g.id === selected) ?? null);
	const node = $derived(
		group ? null : (graph.nodes.get(selected) ?? graph.nodes.get(graph.centre)!)
	);
	/** The node's link: its member entry and the group it sits in. */
	const link = $derived.by((): { member: Member; group: Group } | null => {
		if (!node) return null;
		for (const g of graph.groups) {
			const member = g.members.find((m) => m.id === node.id);
			if (member) return { member, group: g };
		}
		return null;
	});
	const evidence = $derived(link?.member.evidence ?? []);
	const evidenceTotal = $derived(evidence.reduce((n, e) => n + e.n, 0));

	const open = new SvelteSet<string>();
	const keyOf = (type: string) => `${node?.id}|${type}`;
	function toggle(type: string) {
		const k = keyOf(type);
		if (open.has(k)) open.delete(k);
		else open.add(k);
	}

	const nodeOf = (id: string) => graph.nodes.get(id)!;
</script>

<aside class="panel" aria-label="Selected">
	{#if group}
		{@const drawn = Math.min(shown(group), group.members.length)}
		<div class="head">
			<span class="icon"
				><StrokeIcon
					path={group.common ? COMMON_ICON : SOURCES[group.source].icon}
					size={16}
				/></span
			>
			<div class="titles">
				<h3>{group.label}</h3>
				<span class="cap">{group.total.toLocaleString('en-US')} total</span>
			</div>
		</div>
		<div class="line">
			<span class="worth {group.strength}">{STRENGTH[group.strength]}</span>{SOURCES[group.source]
				.label}
		</div>
		{#if group.why}<p class="why">{group.why}</p>{/if}
		<section class="sec">
			<h4>
				{drawn < group.total
					? `Top ${drawn} of ${group.total.toLocaleString('en-US')} · verdict, score`
					: 'Members'}
			</h4>
			<div class="rows">
				{#each group.members.slice(0, drawn) as m (m.id)}
					{@const n = nodeOf(m.id)}
					<button type="button" class="member" onclick={() => onpick(m.id)}>
						<NodeShape
							type={n.type}
							glyph={n.glyph}
							verdict={n.verdict}
							size="mini"
							quiet={m.quiet}
						/>
						<span class="v" title={n.label}>{n.label}</span>
						<VerdictPill verdict={n.verdict} score={n.score} />
					</button>
				{/each}
			</div>
			{#if group.members.length > drawn}
				<button type="button" class="ghost" onclick={() => onmore(group)}
					>Show {Math.min(8, group.members.length - drawn)} more
					<span class="cap">{(group.members.length - drawn).toLocaleString('en-US')} left</span
					></button
				>
			{/if}
		</section>
	{:else if node}
		<div class="head">
			<NodeShape
				type={node.type}
				glyph={node.glyph}
				verdict={node.verdict}
				size="panel"
				quiet={link?.member.quiet}
			/>
			<div class="titles">
				<h3 title={node.label}>{node.label}</h3>
				<span class="meta"
					><VerdictPill verdict={node.verdict} score={node.score} /><span class="cap"
						>{node.sub}</span
					></span
				>
			</div>
		</div>
		{#if link}
			<div class="line">
				<span class="worth {link.member.strength}">{STRENGTH[link.member.strength]}</span>{link
					.group.label}{#if link.member.runs}<span class="cap end"
						>{link.member.runs} {link.member.runs === 1 ? 'run' : 'runs'}</span
					>{/if}
			</div>
		{/if}
		{#if evidence.length}
			<section class="sec">
				<h4>Evidence · {evidenceTotal.toLocaleString('en-US')}</h4>
				<div class="rows">
					{#each evidence as e (e.type)}
						{@const isOpen = open.has(keyOf(e.type))}
						<button
							type="button"
							class="erow"
							aria-expanded={isOpen}
							disabled={e.items.length === 0}
							onclick={() => toggle(e.type)}
						>
							<span class="chv"
								>{#if e.items.length}<StrokeIcon path={isOpen ? CHEV_OPEN : CHEV} />{/if}</span
							>
							<span class="si"><StrokeIcon path={SOURCES[e.source].icon} /></span>
							<span class="t">{e.type}</span>
							<span class="ct">{e.n.toLocaleString('en-US')}</span>
						</button>
						{#if isOpen}
							{#each e.items as item (item.value)}
								{#if item.href}
									<a class="erow sub" href={item.href}
										><span class="t" title={item.value}>{item.value}</span><span class="ct"
											>×{item.count}</span
										></a
									>
								{:else}
									<div class="erow sub">
										<span class="t" title={item.value}>{item.value}</span><span class="ct"
											>×{item.count}</span
										>
									</div>
								{/if}
							{/each}
						{/if}
					{/each}
				</div>
			</section>
		{/if}
		{#if node.id !== graph.centre}
			<div class="actions">
				<a class="btn" href={link?.member.reportHref ?? node.href}
					>{node.type === 'sample' ? 'Open report' : 'Open its page'}</a
				>
			</div>
		{/if}
	{/if}
</aside>

<style>
	.panel {
		display: flex;
		min-width: 0;
		flex-direction: column;
		gap: 18px;
		overflow: hidden auto;
		padding: 20px;
		scrollbar-width: thin;
		scrollbar-color: var(--color-border) transparent;
	}
	.head {
		display: flex;
		align-items: center;
		gap: 12px;
	}
	.titles {
		display: flex;
		min-width: 0;
		flex-direction: column;
		gap: 4px;
	}
	h3 {
		margin: 0;
		overflow: hidden;
		font-size: 14px;
		font-weight: 600;
		line-height: 20px;
		color: var(--color-text-primary);
		text-overflow: ellipsis;
		white-space: nowrap;
	}
	.meta {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 2px 8px;
	}
	.meta .cap {
		white-space: nowrap;
	}
	.cap {
		font-size: 12px;
		line-height: 16px;
		color: var(--color-text-secondary);
	}
	.icon {
		display: inline-flex;
		width: 32px;
		height: 32px;
		flex-shrink: 0;
		align-items: center;
		justify-content: center;
		border: 1px solid var(--color-border);
		border-radius: 8px;
		color: var(--color-text-secondary);
	}
	.line {
		display: flex;
		align-items: center;
		gap: 8px;
		font-size: 13px;
		line-height: 18px;
		color: var(--color-text-primary);
	}
	.end {
		margin-left: auto;
	}
	.worth {
		display: inline-flex;
		height: 20px;
		flex-shrink: 0;
		align-items: center;
		box-sizing: border-box;
		padding: 0 6px;
		border-radius: 4px;
		background: var(--color-bg-card);
		font-size: 12px;
		color: #c7c9d1;
	}
	.worth.strong {
		background: #2c2f37;
		color: var(--color-text-primary);
	}
	.worth.weak {
		border: 1px solid var(--color-border);
		background: none;
		color: var(--color-text-secondary);
	}
	.why {
		margin: 0;
		font-size: 13px;
		line-height: 19px;
		color: #c7c9d1;
	}
	.sec {
		display: flex;
		flex-direction: column;
		gap: 8px;
	}
	h4 {
		margin: 0;
		font-size: 12px;
		font-weight: 500;
		line-height: 16px;
		color: var(--color-text-secondary);
	}
	.rows {
		display: flex;
		flex-direction: column;
	}
	.erow,
	.member {
		display: flex;
		min-height: 30px;
		width: calc(100% + 12px);
		box-sizing: border-box;
		align-items: center;
		gap: 8px;
		margin: 0 -6px;
		padding: 0 6px;
		border: 0;
		border-radius: 6px;
		background: transparent;
		font: inherit;
		font-size: 13px;
		line-height: 18px;
		color: var(--color-text-primary);
		text-align: left;
		text-decoration: none;
		cursor: pointer;
	}
	.erow:hover:not(:disabled),
	.member:hover,
	a.erow:hover {
		background: var(--color-bg-tertiary);
	}
	.erow:disabled {
		cursor: default;
	}
	.chv,
	.si {
		display: inline-flex;
		width: 14px;
		flex-shrink: 0;
		justify-content: center;
		color: var(--color-text-secondary);
	}
	.t,
	.v {
		min-width: 0;
		flex: 1;
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}
	.erow .t {
		font-weight: 500;
	}
	.ct {
		flex-shrink: 0;
		font-size: 12px;
		color: var(--color-text-secondary);
		font-variant-numeric: tabular-nums;
	}
	.erow.sub {
		min-height: 28px;
		padding-left: 50px;
		font-size: 12px;
		color: #c7c9d1;
		cursor: default;
	}
	a.erow.sub {
		cursor: pointer;
	}
	.erow.sub .t {
		font-weight: 400;
	}
	.ghost {
		display: inline-flex;
		align-self: flex-start;
		align-items: center;
		gap: 6px;
		height: 28px;
		margin-left: -8px;
		padding: 0 8px;
		border: 0;
		border-radius: 6px;
		background: none;
		font: inherit;
		font-size: 13px;
		color: #c7c9d1;
		cursor: pointer;
	}
	.ghost:hover {
		background: var(--color-bg-tertiary);
		color: var(--color-text-primary);
	}
	.actions {
		display: flex;
		gap: 8px;
		margin-top: auto;
	}
	.btn {
		display: inline-flex;
		height: 32px;
		box-sizing: border-box;
		align-items: center;
		padding: 0 12px;
		border: 1px solid var(--color-border);
		border-radius: 8px;
		font-size: 13px;
		font-weight: 500;
		color: var(--color-text-primary);
		text-decoration: none;
		white-space: nowrap;
	}
	.btn:hover {
		background: var(--color-bg-tertiary);
	}
</style>
