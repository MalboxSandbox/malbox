<script lang="ts">
	import { ICONS } from '#lib/report/findings/icons.ts';
	import {
		cutName,
		type DetailAction,
		type DetailRow,
		type DetailSection,
		type Details
	} from '#lib/report/findings/item.ts';
	import StrokeIcon from '../processes/StrokeIcon.svelte';
	import Copy from './Copy.svelte';
	import Glyph from './Glyph.svelte';
	import NearbyStrings from './NearbyStrings.svelte';
	import PatternMatches from './PatternMatches.svelte';
	import { getFindingLinks } from './state.svelte.ts';

	/** Everything known about one finding, beside the list. */
	interface Props {
		details: Details;
		/** Labels beside their values instead of above them. */
		flat: boolean;
		onclose: () => void;
		/** Selects another place of the same finding. */
		onpick: (id: string) => void;
	}
	let { details, flat, onclose, onpick }: Props = $props();

	const links = getFindingLinks();

	function go(action: DetailAction) {
		if (!action.target) return;
		if ('set' in action.target) links?.show(action.target.set, action.target.item);
	}
</script>

{#snippet action(a: DetailAction)}
	{@const cls = `btn ${a.small ? 'square' : 'main'}`}
	{#if a.copy !== undefined}
		<Copy class={cls} text={a.copy} label={a.label} size={13}>
			{#snippet children(copied)}
				{#if a.small}<span class="sr-only">{a.label}</span>{:else}{copied ? 'Copied' : a.label}{/if}
			{/snippet}
		</Copy>
	{:else if a.href}
		<a class={cls} href={a.href} download={a.download} title={a.small ? a.label : undefined}>
			{#if a.small}
				<StrokeIcon path={a.icon} /><span class="sr-only">{a.label}</span>
			{:else}
				{a.label}
			{/if}
		</a>
	{:else}
		<button type="button" class={cls} onclick={() => go(a)}>{a.label}</button>
	{/if}
{/snippet}

{#snippet line(r: DetailRow)}
	{@const name = r.tag ? { head: r.name, tail: '' } : cutName(r.name)}
	{#if (r.shape || r.icon) && !flat}<Glyph icon={r.icon} shape={r.shape} tone={r.tone} />{/if}
	<span class="words">
		<span class="first">
			{#if r.tag}
				<span class="pill">{r.name}</span>
			{:else}
				<span class="cut" title={r.name}
					><span class="head">{name.head}</span>{#if name.tail}<span class="tail">{name.tail}</span
						>{/if}</span
				>
			{/if}
			{#if r.note}<span class="small">{r.note}</span>{/if}
			{#if r.end}<span class="small far">{r.end}</span>{/if}
		</span>
		{#if r.sub}<span class="small sub">{r.sub}</span>{/if}
	</span>
{/snippet}

{#snippet content(s: DetailSection)}
	{#if s.type === 'text'}
		{#each s.lines as text, i (i)}<div class="value" class:faint={s.faint}>{text}</div>{/each}
	{:else if s.type === 'value'}
		<div class="data" class:faint={s.faint}>
			{s.text}{#if s.hex}<span class="hexed">{s.hex}</span>{/if}
		</div>
	{:else if s.type === 'rows'}
		{#each s.rows as r, i (i)}
			{#if r.pick !== undefined}
				<button
					type="button"
					class="line"
					class:on={r.on}
					aria-pressed={r.on}
					onclick={() => onpick(r.pick!)}>{@render line(r)}</button
				>
			{:else if r.href}
				<a
					class="line"
					href={r.href}
					target={r.href.startsWith('#') ? undefined : '_blank'}
					rel="noopener noreferrer">{@render line(r)}</a
				>
			{:else}
				<div class="line">{@render line(r)}</div>
			{/if}
		{/each}
	{:else if s.type === 'matches'}
		<PatternMatches label={s.label} matches={s.matches} />
	{:else if s.type === 'nearby'}
		<NearbyStrings pluginKey={s.pluginKey} section={s.section} offset={s.offset} />
	{/if}
{/snippet}

{#snippet pairs(list: [string, string][])}
	{#each list as [key, value], i (i)}
		<dt>{key}</dt>
		<dd class="value">{value}</dd>
	{/each}
{/snippet}

<div class="details" class:flat>
	<div class="top">
		<Glyph icon={details.icon} tone={details.tone} large={!flat} plain={flat} />
		<div class="min-w-0">
			<h4 class="title">{details.title}</h4>
			{#if details.sub}<div class="small">{details.sub}</div>{/if}
		</div>
		<button type="button" class="tool shut" aria-label="Close" title="Close" onclick={onclose}
			><StrokeIcon path={ICONS.close} size={15} /></button
		>
	</div>
	{#if details.about}<p class="about">{details.about}</p>{/if}
	{#if details.actions.length}
		<div class="actions">
			{#each details.actions as a (a.id)}{@render action(a)}{/each}
		</div>
	{/if}
	{#if details.hit}
		<div class="line matched">
			<Glyph icon={ICONS.alert} tone="hit" title="Matched by a rule" />
			<span class="font-medium">{details.hit.rule}</span>
		</div>
	{/if}
	{#if flat}
		<dl class="pairs beside">
			{#each details.sections as s, i (i)}
				{#if s.type === 'pairs'}
					{@render pairs(s.pairs)}
				{:else}
					<dt>{s.label}</dt>
					<dd>{@render content(s)}</dd>
				{/if}
			{/each}
		</dl>
	{:else}
		{#each details.sections as s, i (i)}
			<section>
				{#if s.type !== 'matches'}<h5 class="label">{s.label}</h5>{/if}
				{#if s.type === 'pairs'}
					{#if s.pairs.length}<dl class="pairs">{@render pairs(s.pairs)}</dl>{/if}
					{#if s.href}
						<a class="reference" href={s.href} target="_blank" rel="noopener noreferrer"
							>Reference <StrokeIcon path={ICONS.external} size={12} /></a
						>
					{/if}
				{:else}
					{@render content(s)}
				{/if}
			</section>
		{/each}
	{/if}
</div>

<style>
	.details {
		padding: 20px;
	}
	.details.flat {
		padding: 16px;
	}
	.top {
		display: flex;
		align-items: flex-start;
		gap: 12px;
	}
	.flat .top {
		gap: 10px;
		align-items: center;
	}
	/* One level below the finding's h3 (globals.css heading-4). */
	.title {
		font-size: 13px;
		line-height: 20px;
		font-weight: 600;
		overflow-wrap: anywhere;
	}
	.shut {
		margin: -6px -8px 0 auto;
	}
	.flat .shut {
		margin-top: 0;
	}
	.small {
		font-size: 12px;
		line-height: 16px;
		color: var(--color-text-secondary);
		font-variant-numeric: tabular-nums;
	}
	.about {
		margin-top: 14px;
		line-height: 19px;
	}
	.actions {
		display: flex;
		gap: 8px;
		margin-top: 16px;
	}
	.details:not(.flat) .actions :global(.main) {
		flex: 1;
	}
	.actions :global(.square) {
		flex-shrink: 0;
		width: 32px;
		padding: 0;
	}
	.matched {
		margin-top: 12px;
	}
	.label {
		margin: 20px 0 8px;
		font-size: 12px;
		line-height: 16px;
		font-weight: 500;
		color: var(--color-text-secondary);
	}
	dd {
		min-width: 0;
	}
	.value {
		overflow-wrap: anywhere;
		white-space: pre-wrap;
	}
	.faint {
		color: var(--color-text-secondary);
	}
	.data {
		max-height: 160px;
		overflow: auto;
		padding: 10px 12px;
		border-radius: 8px;
		background: var(--color-bg-secondary);
		white-space: pre-wrap;
		overflow-wrap: anywhere;
		scrollbar-width: thin;
		scrollbar-color: var(--color-border) transparent;
	}
	.hexed {
		margin-left: 10px;
		color: var(--color-text-secondary);
	}
	.line {
		display: flex;
		align-items: flex-start;
		gap: 10px;
		width: 100%;
		padding: 3px 0;
		text-align: left;
	}
	button.line,
	a.line {
		width: calc(100% + 16px);
		margin: 0 -8px;
		padding: 3px 8px;
		border-radius: 8px;
	}
	button.line:hover,
	a.line:hover {
		background: var(--color-bg-secondary);
	}
	button.line.on {
		background: var(--color-bg-card);
	}
	.words {
		flex: 1;
		min-width: 0;
	}
	.first {
		display: flex;
		align-items: center;
		gap: 8px;
		min-height: 24px;
	}
	.first .small {
		flex-shrink: 0;
	}
	.sub {
		display: block;
		overflow-wrap: anywhere;
	}
	.cut {
		display: flex;
		min-width: 0;
	}
	.head {
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: pre;
	}
	.tail {
		flex-shrink: 0;
		white-space: pre;
	}
	.far {
		margin-left: auto;
		flex-shrink: 0;
	}
	.pairs {
		display: grid;
		grid-template-columns: 72px minmax(0, 1fr);
		gap: 6px 12px;
	}
	.beside {
		grid-template-columns: 84px minmax(0, 1fr);
		gap: 10px 12px;
		margin-top: 18px;
	}
	dt {
		color: var(--color-text-secondary);
		overflow-wrap: anywhere;
	}
	.beside .line {
		padding: 0 0 4px;
	}
	.beside .first {
		min-height: 18px;
	}
	.reference {
		display: inline-flex;
		align-items: center;
		gap: 6px;
		margin-top: 8px;
		color: #8b9cfc;
	}
	.reference:hover {
		color: var(--color-text-primary);
	}
	@container (min-width: 820px) {
		.details {
			position: sticky;
			top: 0;
		}
	}
</style>
