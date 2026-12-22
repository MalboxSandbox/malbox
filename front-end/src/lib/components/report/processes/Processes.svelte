<script lang="ts">
	import { onDestroy, untrack } from 'svelte';
	import type { ArtifactLink, TreeNode } from '#lib/api/types.ts';
	import { buildProcessGraph } from '#lib/report/processes.ts';
	import {
		disclose,
		graphLayout,
		relate,
		type ProcessViewMode
	} from '#lib/report/processLayout.ts';
	import { getProcessContext } from './context.ts';
	import { ProcessExplorer } from './explorer.svelte.ts';
	import ProcessDetails from './ProcessDetails.svelte';
	import ProcessView from './ProcessView.svelte';
	import ReplayBar from './ReplayBar.svelte';

	/**
	 * A process tree block: the processes as a graph, tree or list, the
	 * selected one beside it, and a replay of the run when the plugin said when
	 * things happened. With `onopen` it is a small graph to look at, whose nodes
	 * open the full view.
	 */
	interface Props {
		nodes: TreeNode[];
		artifacts?: ArtifactLink[];
		mode?: ProcessViewMode;
		onopen?: (id: string) => void;
	}
	let { nodes, artifacts = [], mode = 'graph', onopen }: Props = $props();

	const HEIGHT = 520;
	const PREVIEW_MAX = 420;

	const context = getProcessContext();
	const graph = $derived.by(() => {
		const { sampleName, techniques } = context();
		return buildProcessGraph(nodes, { sampleName, techniques });
	});
	const explorer = new ProcessExplorer(() => graph);
	onDestroy(() => explorer.pause());

	// A link can ask for one process.
	const requested = $derived(context().requested);
	$effect(() => {
		const id = requested;
		if (id !== null && !onopen) untrack(() => explorer.select(id));
	});

	const replay = $derived(graph.end > 0 && graph.events.length > 1);

	/** No taller than the graph needs, up to a limit. */
	const height = $derived.by(() => {
		const relations = relate(graph);
		const needed = graphLayout(
			relations,
			disclose(relations, { more: {}, unstacked: {} }, null)
		).height;
		return onopen ? Math.max(120, Math.min(PREVIEW_MAX, needed)) : HEIGHT;
	});
</script>

{#if graph.nodes.length > 0}
	<div class="processes">
		{#if onopen}
			<ProcessView {explorer} mode="graph" {height} {onopen} />
		{:else}
			<div class="columns">
				<ProcessView {explorer} {mode} {height} />
				{#if explorer.node}
					<aside aria-label="Selected process" style="--height: {height}px">
						{#key explorer.selected}
							<div class="details">
								<ProcessDetails {explorer} node={explorer.node} {artifacts} />
							</div>
						{/key}
					</aside>
				{/if}
			</div>
			{#if replay}
				<div class="replay"><ReplayBar {explorer} /></div>
			{/if}
		{/if}
	</div>
{/if}

<style>
	.processes {
		--hairline: color-mix(in srgb, var(--color-border) 60%, transparent);
		/* The severity tints of the verdict pills, opaque: lines run behind the shapes. */
		--proc-red: #fca5a5;
		--proc-red-bg: color-mix(in srgb, var(--color-error) 13%, var(--color-bg-secondary));
		--proc-amber: #fde68a;
		--proc-amber-bg: color-mix(in srgb, #f59e0b 13%, var(--color-bg-secondary));
		--proc-quiet-bg: color-mix(in srgb, var(--color-bg-secondary) 50%, var(--color-bg-primary));
		--proc-quiet-line: color-mix(in srgb, var(--color-border) 65%, var(--color-bg-primary));
		--proc-line: color-mix(in srgb, var(--color-text-secondary) 78%, var(--color-bg-primary));
		--proc-line-faint: var(--color-border);
		--proc-line-ghost: color-mix(in srgb, var(--color-border) 50%, var(--color-bg-primary));
		container-type: inline-size;
		overflow: hidden;
		border: 1px solid var(--hairline);
		border-radius: 12px;
	}
	aside {
		min-width: 0;
		overflow: hidden auto;
		border-top: 1px solid var(--hairline);
		padding: 20px;
		scrollbar-width: thin;
		scrollbar-color: var(--color-border) transparent;
	}
	@container (min-width: 820px) {
		.columns {
			display: grid;
			grid-template-columns: minmax(0, 1fr) 326px;
		}
		aside {
			height: var(--height);
			border-top: 0;
			border-left: 1px solid var(--hairline);
		}
	}
	.replay {
		border-top: 1px solid var(--hairline);
	}
	.details {
		animation: details 0.3s cubic-bezier(0.3, 0.7, 0.2, 1);
	}
	@keyframes details {
		from {
			opacity: 0;
			transform: translateY(6px);
		}
	}
	@media (prefers-reduced-motion: reduce) {
		.details {
			animation: none;
		}
	}
</style>
