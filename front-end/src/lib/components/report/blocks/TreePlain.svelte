<script lang="ts">
	import { SvelteSet } from 'svelte/reactivity';
	import type { TreeNode } from '#lib/api/types.ts';
	import Self from './TreePlain.svelte';

	/**
	 * A generic hierarchy: every node is a row with its label as sent, a
	 * toggle when it has children, its meta behind an inspect button and
	 * `meta.technique` as an ATT&CK link.
	 */
	interface Props {
		nodes: TreeNode[];
		depth?: number;
	}
	let { nodes, depth = 0 }: Props = $props();

	const collapsed = new SvelteSet<number>();
	let inspecting = $state<number | null>(null);

	function toggle(idx: number) {
		if (collapsed.has(idx)) collapsed.delete(idx);
		else collapsed.add(idx);
	}

	function parseMeta(meta: unknown): Record<string, string> {
		if (meta == null || typeof meta !== 'object') return {};
		const out: Record<string, string> = {};
		for (const [k, v] of Object.entries(meta as Record<string, unknown>)) {
			if (v == null) continue;
			out[k] = Array.isArray(v)
				? v.join(', ')
				: typeof v === 'object'
					? JSON.stringify(v)
					: String(v);
		}
		return out;
	}
</script>

<ul class="space-y-px" class:ml-4={depth > 0} role={depth === 0 ? 'tree' : 'group'}>
	{#each nodes as n, i (i)}
		{@const hasChildren = (n.children?.length ?? 0) > 0}
		{@const isCollapsed = collapsed.has(i)}
		{@const meta = parseMeta(n.meta)}
		{@const hasMeta = Object.keys(meta).length > 0}
		{@const isInspecting = inspecting === i}
		<li
			role="treeitem"
			aria-selected="false"
			aria-expanded={hasChildren ? !isCollapsed : undefined}
			class="relative"
		>
			{#if depth > 0}
				<span class="pointer-events-none absolute -left-4 top-0 h-full w-4" aria-hidden="true">
					<span class="absolute left-1.5 top-0 h-3 w-px bg-[var(--color-border)]/25"></span>
					<span class="absolute left-1.5 top-3 h-px w-2.5 bg-[var(--color-border)]/25"></span>
					{#if i < nodes.length - 1}
						<span class="absolute left-1.5 top-3 bottom-0 w-px bg-[var(--color-border)]/25"></span>
					{/if}
				</span>
			{/if}

			<div
				class="flex items-center gap-1.5 rounded px-1.5 py-1 transition-colors hover:bg-[var(--color-bg-tertiary)]"
			>
				{#if hasChildren}
					<button
						type="button"
						title={isCollapsed ? 'Expand' : 'Collapse'}
						class="flex size-4 shrink-0 items-center justify-center text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)]"
						onclick={() => toggle(i)}
						aria-expanded={!isCollapsed}
					>
						<svg
							xmlns="http://www.w3.org/2000/svg"
							viewBox="0 0 20 20"
							fill="currentColor"
							class="size-3 transition-transform duration-100 {isCollapsed ? '' : 'rotate-90'}"
						>
							<path
								fill-rule="evenodd"
								d="M7.21 14.77a.75.75 0 0 1 .02-1.06L11.168 10 7.23 6.29a.75.75 0 1 1 1.04-1.08l4.5 4.25a.75.75 0 0 1 0 1.08l-4.5 4.25a.75.75 0 0 1-1.06-.02Z"
								clip-rule="evenodd"
							/>
						</svg>
					</button>
				{:else}
					<span class="size-4 shrink-0"></span>
				{/if}

				<span class="min-w-0 break-all text-[13px] text-[var(--color-text-primary)]">{n.label}</span
				>

				{#if hasChildren && isCollapsed}
					<span class="shrink-0 text-[10px] text-[var(--color-text-secondary)]/60"
						>{n.children?.length}</span
					>
				{/if}

				{#if meta.technique}
					<!-- eslint-disable-next-line svelte/no-navigation-without-resolve -->
					<a
						href="https://attack.mitre.org/techniques/{meta.technique.split('.')[0]}/"
						target="_blank"
						rel="noopener noreferrer"
						class="flex shrink-0 items-center gap-1 rounded-full bg-[var(--color-bg-tertiary)] px-1.5 py-0.5 text-[10px] text-[var(--color-accent)] transition-colors hover:bg-[var(--color-accent)]/15"
					>
						<span class="size-1.5 rounded-full bg-[var(--color-accent)]"></span>
						{meta.technique}
					</a>
				{/if}

				{#if hasMeta}
					<button
						type="button"
						title="Inspect"
						class="ml-auto shrink-0 rounded p-0.5 text-[var(--color-text-secondary)]/40 transition-colors hover:text-[var(--color-text-primary)] {isInspecting
							? '!text-[var(--color-text-primary)]'
							: ''}"
						onclick={() => (inspecting = isInspecting ? null : i)}
					>
						<svg
							xmlns="http://www.w3.org/2000/svg"
							viewBox="0 0 16 16"
							fill="currentColor"
							class="size-3"
						>
							<path
								fill-rule="evenodd"
								d="M15 8A7 7 0 1 1 1 8a7 7 0 0 1 14 0Zm-6-3a1 1 0 1 1-2 0 1 1 0 0 1 2 0ZM6.75 8a.75.75 0 0 0 0 1.5h.75v1.75a.75.75 0 0 0 1.5 0v-2.5A.75.75 0 0 0 8.25 8h-1.5Z"
								clip-rule="evenodd"
							/>
						</svg>
					</button>
				{/if}
			</div>

			{#if isInspecting}
				<div class="mt-0.5 mb-1 ml-[1.625rem] rounded-lg bg-[var(--color-bg-tertiary)] px-3 py-2">
					<dl class="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-[11px]">
						{#each Object.entries(meta) as [k, v] (k)}
							<dt class="text-[var(--color-text-secondary)]">{k}</dt>
							<dd class="break-all font-mono text-[var(--color-text-primary)]">{v}</dd>
						{/each}
					</dl>
				</div>
			{/if}

			{#if hasChildren && !isCollapsed}
				<Self nodes={n.children ?? []} depth={depth + 1} />
			{/if}
		</li>
	{/each}
</ul>
