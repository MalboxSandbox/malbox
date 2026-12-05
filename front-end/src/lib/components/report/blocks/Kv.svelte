<script lang="ts">
	import { SvelteSet } from 'svelte/reactivity';
	import type { KvPair } from '#lib/api/types.ts';
	import { contextmenu } from '#lib/actions/contextmenu.ts';
	import { truncateWithTail } from '#lib/utils/truncate.ts';

	interface Props {
		pairs: KvPair[];
	}
	let { pairs }: Props = $props();

	let copiedId = $state<string | null>(null);
	const expanded = new SvelteSet<number>();

	async function copy(text: string, id: string) {
		if (window.getSelection()?.toString()) return;
		await navigator.clipboard.writeText(text);
		copiedId = id;
		setTimeout(() => (copiedId = null), 1500);
	}

	function toggle(i: number) {
		if (expanded.has(i)) expanded.delete(i);
		else expanded.add(i);
	}
</script>

<dl class="grid grid-cols-[max-content_1fr] gap-x-6 gap-y-2 text-sm">
	{#each pairs as p, i (i)}
		{@const isOpen = expanded.has(i)}
		{@const parts = truncateWithTail(p.value, 100, 12)}
		<dt class="max-w-56">
			<button
				type="button"
				class="w-full cursor-copy truncate text-left transition-colors {copiedId === `k${i}`
					? 'text-[var(--color-accent)]'
					: 'text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)]'}"
				onclick={() => copy(p.key, `k${i}`)}
				title={p.key}
			>
				{p.key}
			</button>
		</dt>
		<dd class="flex min-w-0 flex-col items-start gap-0.5">
			<button
				type="button"
				class="w-full cursor-copy text-left transition-colors {p.mono
					? 'font-mono text-xs'
					: ''} {copiedId === `v${i}`
					? 'text-[var(--color-accent)]'
					: 'text-[var(--color-text-primary)] hover:text-[var(--color-accent)]'}"
				onclick={() => copy(p.value, `v${i}`)}
				title="Click to copy"
				use:contextmenu={{ type: 'generic', value: p.value, metadata: { label: p.key } }}
			>
				{#if isOpen || !parts.truncated}
					<span class="whitespace-pre-wrap break-all">{p.value}</span>
				{:else}
					<span class="break-all"
						>{parts.head}<span class="text-[var(--color-text-secondary)]">…</span>{parts.tail}</span
					>
				{/if}
			</button>
			{#if parts.truncated}
				<button
					type="button"
					class="text-xs text-[var(--color-text-secondary)] transition-colors hover:text-[var(--color-text-primary)]"
					aria-expanded={isOpen}
					onclick={() => toggle(i)}
				>
					{isOpen ? 'Show less' : `Show all ${p.value.length} characters`}
				</button>
			{/if}
		</dd>
	{/each}
</dl>
