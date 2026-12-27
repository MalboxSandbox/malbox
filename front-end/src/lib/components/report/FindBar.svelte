<script lang="ts" generics="K extends string, S extends string">
	import type { Snippet } from 'svelte';
	import { ICONS } from '#lib/report/findings/icons.ts';
	import StrokeIcon from './processes/StrokeIcon.svelte';

	/**
	 * Toolbar over a list tab: find, chips that narrow to one group (picking the
	 * picked one again shows all), a sort menu and the tab's own `tools` (such
	 * as list or grid) on the right.
	 */
	interface Props {
		query: string;
		placeholder: string;
		label: string;
		/** Rows the query matches, before a chip narrows them. */
		total: number;
		chips: { id: K; label: string; count: number }[];
		chip: K | '';
		sorts?: readonly { id: S; label: string }[];
		sort?: S;
		tools?: Snippet;
	}
	let {
		query = $bindable(),
		placeholder,
		label,
		total,
		chips,
		chip = $bindable(),
		sorts = [],
		sort = $bindable(),
		tools
	}: Props = $props();

	const SORT = 'm3 16 4 4 4-4M7 20V4M11 4h10M11 8h7M11 12h4';
	let sortOpen = $state(false);

	function onkeydown(e: KeyboardEvent) {
		if (e.key === 'Escape' && sortOpen) sortOpen = false;
	}
</script>

<svelte:window {onkeydown} />

<div class="findbar">
	<div class="bar">
		<label class="find">
			<StrokeIcon path={ICONS.search} />
			<input type="text" {placeholder} aria-label={label} bind:value={query} />
			{#if query}
				<button type="button" class="clear" aria-label="Clear" onclick={() => (query = '')}
					><StrokeIcon path={ICONS.close} size={12} /></button
				>
			{/if}
		</label>
		{#if chips.length > 1}
			<div class="chips" role="group" aria-label="Show only">
				<button
					type="button"
					class="chip"
					class:on={chip === ''}
					aria-pressed={chip === ''}
					onclick={() => (chip = '')}>All<span class="n">{total}</span></button
				>
				{#each chips as c (c.id)}
					<button
						type="button"
						class="chip"
						class:on={chip === c.id}
						class:off={c.count === 0}
						aria-pressed={chip === c.id}
						onclick={() => (chip = chip === c.id ? '' : c.id)}
						>{c.label}<span class="n">{c.count}</span></button
					>
				{/each}
			</div>
		{/if}
		{#if sorts.length > 1 || tools}
			<div class="tools">
				{#if sorts.length > 1}
					<div class="sorter">
						<button
							type="button"
							class="sort"
							aria-haspopup="menu"
							aria-expanded={sortOpen}
							onclick={() => (sortOpen = !sortOpen)}
							><StrokeIcon path={SORT} />{sorts.find((s) => s.id === sort)?.label}<StrokeIcon
								path="m6 9 6 6 6-6"
								size={13}
							/></button
						>
						{#if sortOpen}
							<button
								type="button"
								class="scrim"
								aria-label="Close menu"
								tabindex="-1"
								onclick={() => (sortOpen = false)}
							></button>
							<div class="menu" role="menu">
								{#each sorts as s (s.id)}
									<button
										type="button"
										role="menuitemradio"
										aria-checked={sort === s.id}
										class="item"
										onclick={() => {
											sort = s.id;
											sortOpen = false;
										}}
										>{s.label}{#if sort === s.id}<StrokeIcon
												path={ICONS.check}
												size={13}
												class="ml-auto"
											/>{/if}</button
									>
								{/each}
							</div>
						{/if}
					</div>
				{/if}
				{@render tools?.()}
			</div>
		{/if}
	</div>
</div>

<style>
	.findbar {
		container-type: inline-size;
		font-size: 13px;
		line-height: 18px;
		color: var(--color-text-primary);
	}
	.findbar :global(:is(button, input):focus-visible) {
		outline: 2px solid var(--color-accent);
		outline-offset: 1px;
	}
	.bar {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 8px;
		padding-bottom: 8px;
	}
	.find {
		display: flex;
		flex: 0 1 240px;
		min-width: 140px;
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
	.clear {
		display: inline-flex;
		flex-shrink: 0;
		align-items: center;
		justify-content: center;
		width: 20px;
		height: 20px;
		margin-right: -4px;
		border-radius: 6px;
	}
	.clear:hover {
		background: var(--color-bg-tertiary);
		color: var(--color-text-primary);
	}
	.chips {
		display: flex;
		flex-wrap: wrap;
		gap: 2px;
	}
	.chip,
	.sort {
		display: inline-flex;
		align-items: center;
		gap: 6px;
		height: 32px;
		padding: 0 10px;
		border-radius: 8px;
		font-size: 12px;
		font-weight: 500;
		white-space: nowrap;
		color: var(--color-text-secondary);
	}
	.chip:hover,
	.sort:hover {
		color: var(--color-text-primary);
	}
	.chip.on {
		background: var(--color-bg-card);
		color: var(--color-text-primary);
	}
	.chip.off {
		opacity: 0.45;
	}
	/* The count sits close to its label, in proportional digits so a 1 does not leave a gap. */
	.chip {
		gap: 4px;
	}
	.n {
		font-weight: 400;
		color: var(--color-text-secondary);
	}
	.tools {
		display: flex;
		align-items: center;
		gap: 8px;
		margin-left: auto;
	}
	.sort {
		padding-right: 8px;
	}
	.sort:hover,
	.sort[aria-expanded='true'] {
		background: var(--color-bg-secondary);
	}
	.sorter {
		position: relative;
	}
	.scrim {
		position: fixed;
		inset: 0;
		z-index: 40;
		cursor: default;
	}
	.menu {
		position: absolute;
		right: 0;
		top: calc(100% + 4px);
		z-index: 50;
		display: flex;
		flex-direction: column;
		min-width: 168px;
		padding: 4px;
		border: 1px solid var(--color-border);
		border-radius: 12px;
		background: var(--color-bg-secondary);
		box-shadow: 0 10px 15px -3px rgb(0 0 0 / 0.25);
	}
	.item {
		display: flex;
		align-items: center;
		gap: 8px;
		height: 32px;
		padding: 0 10px;
		border-radius: 8px;
		font-size: 12px;
		text-align: left;
		color: var(--color-text-primary);
	}
	.item:hover {
		background: var(--color-bg-tertiary);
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
		.tools {
			order: 1;
			margin-left: 0;
		}
	}
</style>
