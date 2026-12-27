import { search } from '#lib/api/search.ts';
import type { FetchLike } from '#lib/api/client.ts';
import type { ResultHit, SampleHit } from '#lib/api/types.ts';
import { clause, indicatorQuery } from '#lib/search/query.ts';
import { sampleNames } from '#lib/search/names.ts';
import {
	indicatorGroups,
	reportedByFindings,
	sampleGroups,
	type Graph,
	type GraphNode,
	type Group
} from './model.ts';

/** Findings read per expansion. */
export const EXPAND_FINDINGS = 100;

export interface Expansion {
	groups: Group[];
	nodes: Map<string, GraphNode>;
}

/**
 * What one more hop from `node` finds: the samples that report an indicator, or
 * the indicators a sample's findings carry. Nodes already on `graph` are reused.
 */
export async function expand(
	fetchFn: FetchLike,
	graph: Graph,
	node: GraphNode
): Promise<Expansion> {
	const nodes = new Map(graph.nodes);
	if (node.type === 'indicator' && node.kind && node.value) {
		const findings = await search<ResultHit>(fetchFn, 'results', {
			q: indicatorQuery(node.kind, node.value, 'results'),
			limit: EXPAND_FINDINGS
		});
		const shas = [...new Set(findings.items.map((f) => f.sha256))].slice(0, 50);
		const samples = shas.length
			? await search<SampleHit>(fetchFn, 'samples', {
					q: shas.map((s) => clause('sha256', s)).join(' OR '),
					limit: 50
				})
			: { items: [] as SampleHit[] };
		const names = await sampleNames(fetchFn, shas);
		return {
			groups: sampleGroups(node.id, node.kind, samples.items, findings.items, names, nodes),
			nodes
		};
	}
	if (node.type === 'sample' && node.sha256) {
		const findings = await search<ResultHit>(fetchFn, 'results', {
			q: clause('sha256', node.sha256),
			limit: EXPAND_FINDINGS
		});
		return { groups: indicatorGroups(node.id, reportedByFindings(findings.items), nodes), nodes };
	}
	return { groups: [], nodes };
}
