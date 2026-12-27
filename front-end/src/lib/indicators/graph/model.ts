import type {
	Classification,
	RelatedIndicator as ConnectorRelation,
	ResultHit,
	SampleHit
} from '#lib/api/types.ts';
import { formatBytes } from '#lib/api/format.ts';
import { indicatorHref } from '#lib/search/query.ts';
import { shortHash } from '#lib/search/names.ts';
import type { RelationGroup } from '#lib/search/relations.ts';
import {
	RELATIONS,
	glyphOf,
	indicatorRelation,
	isCommon,
	isGraphKind,
	parentDomain,
	sampleRelation,
	tagOf,
	type RelationId,
	type Source,
	type Strength
} from './catalog.ts';
import type { GlyphName } from './glyphs.ts';

/** A sample or an indicator: one node per thing, wherever it is linked from. */
export interface GraphNode {
	id: string;
	type: 'sample' | 'indicator';
	label: string;
	/** `Sample`, or the indicator's kind in short (`Domain`, `Mutex`). */
	tag: string;
	/** Under the name: file type and size, or the kind. */
	sub: string;
	glyph: GlyphName;
	verdict: Classification | null;
	score: number | null;
	href: string;
	kind?: string;
	value?: string;
	sha256?: string;
}

/** One distinct observation, with how often it was made. */
export interface EvidenceItem {
	value: string;
	count: number;
	href?: string;
}

/** Evidence of one type (Run, Static, a connector…): a row that opens to its distinct values. */
export interface EvidenceGroup {
	source: Source;
	type: string;
	/** Observations in all; can exceed the items' counts when only a summary is known. */
	n: number;
	items: EvidenceItem[];
}

/** A node in a group, with what links it to the group's parent. */
export interface Member {
	id: string;
	evidence: EvidenceGroup[];
	/** Runs the link was seen in, when known. */
	runs: number;
	strength: Strength;
	/** Folded or one-off: greyed, same size. */
	quiet?: boolean;
	/** Where the report shows it, when that is a run of the sample. */
	reportHref?: string;
}

/** A kind of link from one node: the pill on the graph, with its members fanned behind. */
export interface Group {
	id: string;
	parent: string;
	relation: RelationId;
	label: string;
	source: Source;
	strength: Strength;
	means: string;
	/** Why it is weak, in one line. */
	why?: string;
	/** Members not drawn elsewhere, most telling first. */
	members: Member[];
	/** Things linked this way in all, drawn or not. */
	total: number;
	common: boolean;
}

export interface Graph {
	centre: string;
	nodes: Map<string, GraphNode>;
	groups: Group[];
}

const WHY: Partial<Record<RelationId, string>> = {
	embedded_in: 'String only; not seen in a run.',
	embedded: 'Strings only; not seen in a run.',
	seen_with: 'Same samples only.',
	imports: 'Shared by many programs.',
	strings: 'Strings only.',
	common: 'Folded, not removed.'
};

export const sampleId = (sha256: string) => `s:${sha256.toLowerCase()}`;
export const indicatorId = (kind: string, value: string) => `i:${kind}|${value.toLowerCase()}`;

const VERDICT_RANK: Record<string, number> = { malicious: 3, suspicious: 2, unknown: 1 };

/** Most telling first: worst verdict, then score, then the most evidence, then name. */
export function rankMembers(members: Member[], nodes: Map<string, GraphNode>): Member[] {
	const weight = (m: Member) => m.evidence.reduce((n, e) => n + e.n, 0);
	return [...members].sort((a, b) => {
		const x = nodes.get(a.id)!;
		const y = nodes.get(b.id)!;
		return (
			(VERDICT_RANK[y.verdict ?? ''] ?? 0) - (VERDICT_RANK[x.verdict ?? ''] ?? 0) ||
			(y.score ?? -1) - (x.score ?? -1) ||
			weight(b) - weight(a) ||
			x.label.localeCompare(y.label)
		);
	});
}

function group(
	parent: string,
	relation: RelationId,
	members: Member[],
	nodes: Map<string, GraphNode>,
	extra: Partial<Group> = {}
): Group {
	const r = RELATIONS[relation];
	return {
		id: `${parent}>${relation}${extra.label ? ':' + extra.label : ''}`,
		parent,
		relation,
		label: r.label,
		source: r.source,
		strength: r.strength,
		means: r.means,
		why: WHY[relation],
		members: rankMembers(members, nodes),
		total: members.length,
		common: relation === 'common',
		...extra
	};
}

// ---- nodes ----

/** Short file type: the last part of a MIME-like type, such as `PE32`. */
function shortType(type: string | null, magic: string): string {
	if (!type) return magic.split(/[,(]/)[0].trim() || 'File';
	const last = type.split('/').at(-1) ?? type;
	return last.length <= 6 ? last.toUpperCase() : last.charAt(0).toUpperCase() + last.slice(1);
}

function sampleGlyph(type: string | null, name: string): GlyphName {
	const t = `${type ?? ''} ${name}`.toLowerCase();
	if (/script|javascript|powershell|vbs|\.(js|ps1|vbs|bat|cmd|hta|py|sh)\b/.test(t))
		return 'prompt';
	if (/document|office|word|excel|pdf|rtf|html|shortcut|\.(docm?|xlsm?|pdf|lnk|html?)\b/.test(t))
		return 'page';
	return 'cube';
}

export function sampleNode(
	s: Pick<SampleHit, 'sha256' | 'type' | 'magic' | 'size' | 'verdict' | 'score'>,
	name?: string
): GraphNode {
	const label = name || shortHash(s.sha256);
	return {
		id: sampleId(s.sha256),
		type: 'sample',
		label,
		tag: 'Sample',
		sub: `${shortType(s.type, s.magic)} · ${formatBytes(s.size)}`,
		glyph: sampleGlyph(s.type, label),
		verdict: s.verdict,
		score: s.score,
		href: `/samples/${s.sha256}`,
		sha256: s.sha256
	};
}

export function indicatorNode(
	kind: string,
	value: string,
	verdict: Classification | null = null,
	score: number | null = null
): GraphNode {
	return {
		id: indicatorId(kind, value),
		type: 'indicator',
		label: value,
		tag: tagOf(kind),
		sub: tagOf(kind),
		glyph: glyphOf(kind),
		verdict,
		score,
		href: indicatorHref(kind, value),
		kind,
		value
	};
}

// ---- evidence ----

function tally(values: { value: string; href?: string }[]): EvidenceItem[] {
	const out = new Map<string, EvidenceItem>();
	for (const v of values) {
		const e = out.get(v.value);
		if (e) e.count++;
		else out.set(v.value, { value: v.value, count: 1, href: v.href });
	}
	return [...out.values()].sort((a, b) => b.count - a.count || a.value.localeCompare(b.value));
}

/** A sample's findings that name the indicator, as Run and Static rows. */
function findingEvidence(findings: ResultHit[]): EvidenceGroup[] {
	const out: EvidenceGroup[] = [];
	for (const [stage, source, type] of [
		['dynamic', 'run', 'Run'],
		['static', 'file', 'Static']
	] as const) {
		const mine = findings.filter((f) => f.source === stage);
		if (!mine.length) continue;
		out.push({
			source,
			type,
			n: mine.length,
			items: tally(
				mine.map((f) => ({
					value: f.summary ?? `${f.plugin} finding`,
					href: `/samples/${f.sha256}?run=${f.task_id}`
				}))
			)
		});
	}
	return out;
}

/**
 * Samples that reported an indicator of `kind`, grouped by how they did: seen in a
 * run, held in the file, or only named by a report.
 */
export function sampleGroups(
	parent: string,
	kind: string,
	samples: SampleHit[],
	findings: ResultHit[],
	names: ReadonlyMap<string, string>,
	nodes: Map<string, GraphNode>,
	totals: Partial<Record<RelationId, number>> = {}
): Group[] {
	const byRelation = new Map<RelationId, Member[]>();
	for (const s of samples) {
		const mine = findings.filter((f) => f.sha256 === s.sha256);
		const stage = mine.some((f) => f.source === 'dynamic')
			? 'dynamic'
			: mine.length
				? 'static'
				: null;
		const relation = sampleRelation(kind, stage);
		const node = sampleNode(s, names.get(s.sha256));
		if (!nodes.has(node.id)) nodes.set(node.id, node);
		const runs = new Set(mine.filter((f) => f.source === 'dynamic').map((f) => f.task_id));
		const lastRun = mine.find((f) => f.source === 'dynamic')?.task_id;
		const m: Member = {
			id: node.id,
			evidence: findingEvidence(mine),
			runs: runs.size,
			strength: RELATIONS[relation].strength,
			reportHref: lastRun ? `/samples/${s.sha256}?run=${lastRun}` : undefined
		};
		byRelation.set(relation, [...(byRelation.get(relation) ?? []), m]);
	}
	return [...byRelation].map(([relation, members]) =>
		group(parent, relation, members, nodes, {
			total: Math.max(members.length, totals[relation] ?? 0)
		})
	);
}

/** An indicator a sample reported, with the stage and words of each report of it. */
export interface Reported {
	kind: string;
	value: string;
	stage: 'dynamic' | 'static' | null;
	context?: string | null;
	verdict?: Classification | null;
	score?: number | null;
}

/** A sample's indicators, grouped by the catalogue; common infrastructure folds into one group. */
export function indicatorGroups(
	parent: string,
	reported: Reported[],
	nodes: Map<string, GraphNode>
): Group[] {
	const seen = new Map<string, { r: Reported; all: Reported[] }>();
	for (const r of reported) {
		if (!isGraphKind(r.kind) || !r.value.trim()) continue;
		const id = indicatorId(r.kind, r.value);
		const e = seen.get(id);
		if (e) {
			e.all.push(r);
			// The strongest report places it: a run beats the file.
			if (r.stage === 'dynamic' && e.r.stage !== 'dynamic') e.r = r;
		} else seen.set(id, { r, all: [r] });
	}
	const byRelation = new Map<RelationId, Member[]>();
	for (const [id, { r, all }] of seen) {
		const common = isCommon(r.kind, r.value);
		const relation: RelationId = common ? 'common' : indicatorRelation(r.kind, r.stage);
		if (!nodes.has(id))
			nodes.set(id, indicatorNode(r.kind, r.value, r.verdict ?? null, r.score ?? null));
		const evidence: EvidenceGroup[] = [];
		for (const [stage, source, type] of [
			['dynamic', 'run', 'Run'],
			['static', 'file', 'Static'],
			[null, 'report', 'Report']
		] as const) {
			const mine = all.filter((x) => x.stage === stage);
			if (!mine.length) continue;
			evidence.push({
				source,
				type,
				n: mine.length,
				items: tally(mine.map((x) => ({ value: x.context?.trim() || 'reported' })))
			});
		}
		const m: Member = {
			id,
			evidence,
			runs: 0,
			strength: RELATIONS[relation].strength,
			quiet: common
		};
		byRelation.set(relation, [...(byRelation.get(relation) ?? []), m]);
	}
	return [...byRelation].map(([relation, members]) => group(parent, relation, members, nodes));
}

// ---- the two graphs ----

export interface IndicatorGraphInput {
	kind: string;
	value: string;
	verdict: Classification | null;
	score: number | null;
	samples: SampleHit[];
	/** Samples that report it in all, when more than `samples`. */
	sampleTotal: number;
	findings: ResultHit[];
	names: ReadonlyMap<string, string>;
	/** Indicators reported in the same samples. */
	seenWith: RelationGroup[];
	/** What `seenWith` counts count. */
	unit: 'sample' | 'finding';
	/** What indicator connectors relate to it. */
	related: ConnectorRelation[];
}

/** The graph around an indicator page's indicator. */
export function indicatorGraph(input: IndicatorGraphInput): Graph {
	const nodes = new Map<string, GraphNode>();
	const centre = indicatorNode(input.kind, input.value, input.verdict, input.score);
	nodes.set(centre.id, centre);
	const groups: Group[] = [];

	// Samples: the drawn ones carry their findings; the total says how many exist.
	const drawn = sampleGroups(
		centre.id,
		input.kind,
		input.samples,
		input.findings,
		input.names,
		nodes
	);
	if (drawn.length === 1 && input.sampleTotal > input.samples.length) {
		drawn[0].total = input.sampleTotal;
	}
	groups.push(...drawn);

	// The name's own family: its parent, and names seen under it.
	if (input.kind === 'network.domain') {
		const parent = parentDomain(input.value);
		if (parent) {
			const n = indicatorNode('network.domain', parent);
			nodes.set(n.id, n);
			groups.push(
				group(
					centre.id,
					'parent',
					[
						{
							id: n.id,
							evidence: [
								{
									source: 'computed',
									type: 'Name',
									n: 1,
									items: [{ value: `one label up from ${input.value}`, count: 1 }]
								}
							],
							runs: 0,
							strength: 'normal'
						}
					],
					nodes
				)
			);
		}
	}

	// Connectors: one group per kind of relation they name.
	const byContext = new Map<string, ConnectorRelation[]>();
	for (const r of input.related) {
		if (!isGraphKind(r.kind)) continue;
		const key = r.context?.trim() || 'Related';
		byContext.set(key, [...(byContext.get(key) ?? []), r]);
	}
	for (const [context, rels] of byContext) {
		const members: Member[] = [];
		for (const r of rels) {
			const id = indicatorId(r.kind, r.value);
			if (id === centre.id || members.some((m) => m.id === id)) continue;
			if (!nodes.has(id)) nodes.set(id, indicatorNode(r.kind, r.value));
			members.push({
				id,
				evidence: [
					{
						source: 'connector',
						type: r.connector,
						n: 1,
						items: [{ value: context, count: 1 }]
					}
				],
				runs: 0,
				strength: 'normal'
			});
		}
		if (members.length) {
			const label = context.charAt(0).toUpperCase() + context.slice(1);
			groups.push(group(centre.id, 'connector', members, nodes, { label }));
		}
	}

	// Seen in the same samples: weak, and common infrastructure folds apart.
	const unit = input.unit === 'sample' ? 'sample' : 'finding';
	const sub: Member[] = [];
	const withIt: Member[] = [];
	const common: Member[] = [];
	for (const g of input.seenWith) {
		for (const r of g.items) {
			if (!isGraphKind(r.kind)) continue;
			const id = indicatorId(r.kind, r.value);
			if (nodes.has(id)) continue;
			nodes.set(id, indicatorNode(r.kind, r.value));
			const isSub =
				input.kind === 'network.domain' &&
				r.kind === 'network.domain' &&
				r.value.toLowerCase().endsWith('.' + input.value.toLowerCase());
			const m: Member = {
				id,
				evidence: [
					{
						source: 'computed',
						type: isSub ? 'Name' : `Same ${unit}s`,
						n: isSub ? 1 : r.count,
						items: isSub ? [{ value: `under ${input.value}`, count: 1 }] : []
					}
				],
				runs: 0,
				strength: isSub ? 'normal' : 'weak',
				quiet: isCommon(r.kind, r.value)
			};
			(isSub ? sub : m.quiet ? common : withIt).push(m);
		}
	}
	if (sub.length) groups.push(group(centre.id, 'subdomains', sub, nodes));
	if (withIt.length) groups.push(group(centre.id, 'seen_with', withIt, nodes));
	if (common.length) groups.push(group(centre.id, 'common', common, nodes));

	return { centre: centre.id, nodes, groups };
}

export interface SampleGraphInput {
	sha256: string;
	name: string;
	type: string | null;
	magic: string;
	size: number;
	verdict: Classification | null;
	score: number | null;
	indicators: Reported[];
}

/** The graph around a sample: its indicators, by kind of link. */
export function sampleGraph(input: SampleGraphInput): Graph {
	const nodes = new Map<string, GraphNode>();
	const centre = sampleNode(input, input.name);
	nodes.set(centre.id, centre);
	return { centre: centre.id, nodes, groups: indicatorGroups(centre.id, input.indicators, nodes) };
}

/** A sample's indicators, as its findings in search carry them (each finding's first ones). */
export function reportedByFindings(findings: ResultHit[]): Reported[] {
	return findings.flatMap((f) =>
		f.indicators.map((i) => ({
			kind: i.kind,
			value: i.value,
			stage: f.source,
			context: f.summary
		}))
	);
}

/**
 * Adds groups found by expanding a node. A thing already on the graph keeps its
 * place: the new group counts it but does not draw it again.
 */
export function mergeGroups(graph: Graph, found: Group[], nodes: Map<string, GraphNode>): Graph {
	const all = new Map(graph.nodes);
	const drawn = new Set<string>([
		graph.centre,
		...graph.groups.flatMap((g) => g.members.map((m) => m.id))
	]);
	const known = new Set(graph.groups.map((g) => g.id));
	const added: Group[] = [];
	for (const g of found) {
		if (known.has(g.id)) continue;
		const members = g.members.filter((m) => !drawn.has(m.id));
		// Everything in it is drawn already: a pill with nothing behind it says nothing.
		if (members.length === 0) continue;
		for (const m of members) {
			drawn.add(m.id);
			const n = nodes.get(m.id);
			if (n && !all.has(m.id)) all.set(m.id, n);
		}
		added.push({ ...g, members });
	}
	return { ...graph, nodes: all, groups: [...graph.groups, ...added] };
}

/** Removes the groups an expansion of `id` added, with everything they in turn added. */
export function collapse(graph: Graph, id: string): Graph {
	const drop = new Set<string>();
	const walk = (parent: string) => {
		for (const g of graph.groups) {
			if (g.parent !== parent || drop.has(g.id)) continue;
			drop.add(g.id);
			for (const m of g.members) walk(m.id);
		}
	};
	walk(id);
	return { ...graph, groups: graph.groups.filter((g) => !drop.has(g.id)) };
}
