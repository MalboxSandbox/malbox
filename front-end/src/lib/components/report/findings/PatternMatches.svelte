<script lang="ts">
	import type { PatternMatch } from '#lib/report/findings/item.ts';

	/** The strings a rule matched, as text or as the bytes in the file. */
	interface Props {
		label: string;
		matches: PatternMatch[];
	}
	let { label, matches }: Props = $props();

	const FEW = 3;
	const PER_LINE = 8;
	const MAX_BYTES = 64;

	let hex = $state(false);
	let all = $state(false);
	const shown = $derived(all || matches.length <= FEW + 1 ? matches : matches.slice(0, FEW));

	function dump(m: PatternMatch): { offset: string; bytes: string; text: string }[] {
		const bytes = m.bytes?.slice(0, MAX_BYTES) ?? [];
		const lines = [];
		for (let i = 0; i < bytes.length; i += PER_LINE) {
			const part = bytes.slice(i, i + PER_LINE);
			lines.push({
				offset: ((m.offset ?? 0) + i).toString(16).padStart(6, '0'),
				bytes: part.map((b) => b.toString(16).padStart(2, '0')).join(' '),
				text: part.map((b) => (b > 31 && b < 127 ? String.fromCharCode(b) : '.')).join('')
			});
		}
		return lines;
	}
</script>

<div class="heading">
	<h4>{label}</h4>
	{#if matches.some((m) => m.bytes)}
		<button
			type="button"
			class="mini"
			class:on={hex}
			aria-pressed={hex}
			onclick={() => (hex = !hex)}>Hex</button
		>
	{/if}
</div>
{#each shown as m (m.id)}
	<div class="match">
		<div class="meta">
			<span>{m.id}</span>
			{#if m.encoding}<span class="pill">{m.encoding}</span>{/if}
			{#if m.count > 1}<span>×{m.count}</span>{/if}
			{#if m.offset !== null}<span class="offset">0x{m.offset.toString(16)}</span>{/if}
		</div>
		{#if hex && m.bytes}
			{#each dump(m) as l (l.offset)}
				<div class="bytes">
					<i>{l.offset}</i><span>{l.bytes}</span><i class="ascii">{l.text}</i>
				</div>
			{/each}
		{:else if m.text}
			<div class="string">{m.text}</div>
		{/if}
	</div>
{/each}
{#if shown.length < matches.length}
	<button type="button" class="more" onclick={() => (all = true)}
		>Show {matches.length - shown.length} more</button
	>
{/if}

<style>
	.heading {
		display: flex;
		align-items: center;
		justify-content: space-between;
		margin: 20px 0 8px;
		font-size: 12px;
		line-height: 16px;
		font-weight: 500;
		color: var(--color-text-secondary);
	}
	.mini {
		height: 22px;
		margin: -3px 0;
		padding: 0 8px;
		border-radius: 6px;
		background: var(--color-bg-tertiary);
	}
	.mini:hover {
		color: var(--color-text-primary);
	}
	.mini.on {
		background: var(--color-border);
		color: var(--color-text-primary);
	}
	.match + .match {
		margin-top: 12px;
	}
	.meta {
		display: flex;
		align-items: center;
		gap: 8px;
		font-size: 12px;
		line-height: 20px;
		color: var(--color-text-secondary);
	}
	.offset {
		margin-left: auto;
		font-variant-numeric: tabular-nums;
	}
	.string {
		overflow-wrap: anywhere;
		white-space: pre-wrap;
	}
	.bytes {
		display: flex;
		justify-content: space-between;
		gap: 8px;
		font:
			11px/18px ui-monospace,
			'Cascadia Mono',
			Menlo,
			Consolas,
			monospace;
		white-space: pre;
	}
	.bytes span {
		flex: 1;
	}
	.bytes i {
		font-style: normal;
		color: var(--color-text-secondary);
	}
	.ascii {
		width: 8ch;
	}
	.more {
		height: 32px;
		margin: 4px 0 0 -8px;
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
</style>
