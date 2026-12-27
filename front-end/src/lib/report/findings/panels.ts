import type { ArtifactView } from '#lib/artifacts/view.ts';
import type { Block, Section, TaskTree } from '#lib/api/types.ts';
import {
	isProcessTree,
	pluginKey,
	pluginDisplayName,
	sectionView,
	type PluginView,
	type ReportSectionView,
	type TabContent,
	type TopicView
} from '#lib/report/model.ts';
import { buildProcessGraph } from '#lib/report/processes.ts';
import { TOPICS, topicLabel, topicRank } from '#lib/report/topics.ts';
import { isAddress, staticAddresses, type AddressSource } from './addresses.ts';
import { detections, type Evidence } from './detections.ts';
import { filesInside, shortPath, writtenFiles } from './files.ts';
import { ICONS } from './icons.ts';
import { plural, type DetailRow, type FindingSet } from './item.ts';
import { destinations } from './network.ts';
import { registryPath, registryValues } from './registry.ts';
import { RunInfo, type TimeMatch } from './run.ts';
import { hasFindings, readTable, tableKind, text, type FindingTable } from './tables.ts';

/**
 * What a tab shows as finding components instead of plain sections: the
 * tables of one topic, merged across every plugin and collector. Whatever a
 * component does not show stays a section below it, so nothing a plugin sent
 * is lost.
 */

export interface TopicFindings {
	/** Null while loading, and when no table of the topic is one we know. */
	set: FindingSet | null;
	loading: boolean;
	/** Sections, or the parts of them, that still show as they are; empty while loading. */
	rest: ReportSectionView[];
	/** Who did what in the run, which other blocks (the timeline) go by too. */
	run?: RunInfo;
}

export interface FindingsInput {
	content: TabContent;
	/** A section's full content, once loaded. */
	loaded: (
		pluginKey: string,
		id: string
	) => { section: Section | null; error: string | null } | undefined;
	sampleName: string | null;
	/** Addresses static analysis found, for the static tab. */
	addresses: AddressSource[];
	/** Files static analysis took out of the sample, for the static tab. */
	inside: ArtifactView[];
	/** Files the run left behind that Malbox stored. */
	kept: ArtifactView[];
	artifactHref: (id: number) => string;
}

/**
 * Whether a section's full content is needed for the component. A collapsed
 * section waits for the user, except beside detections, where it can hold the
 * rules' metadata.
 */
export function isNeeded(topic: string, s: ReportSectionView): boolean {
	return hasFindings(topic) && s.omitted > 0 && (!s.collapsed || topic === 'detections');
}

/** The tab with a topic for findings that no section has: addresses, and files inside the sample. */
export function withFindingTopics(
	content: TabContent,
	{ addresses, inside }: Pick<FindingsInput, 'addresses' | 'inside'>
): TabContent {
	const wanted = [...(addresses.length ? ['network'] : []), ...(inside.length ? ['embedded'] : [])];
	const missing = wanted.filter((id) => !content.topics.some((t) => t.id === id));
	if (missing.length === 0) return content;
	const topics = [...content.topics];
	for (const id of missing) {
		const topic: TopicView = { id, anchor: `topic-${id}`, label: topicLabel(id), sections: [] };
		const rank = topicRank(id)!;
		const at = topics.findIndex((t) => (topicRank(t.id) ?? TOPICS.length) > rank);
		topics.splice(at === -1 ? topics.length : at, 0, topic);
	}
	return { ...content, topics };
}

/** Ids of the files static analysis took out of the sample, or out of a file it took out. */
export function insideIds(tree: TaskTree): Set<number> {
	const jobs = new Set(tree.jobs.filter((j) => j.stage === 'static').map((j) => j.id));
	const out = new Set<number>();
	for (let grew = true; grew; ) {
		grew = false;
		for (const e of tree.edges) {
			const from = e.parent_artifact_id === tree.root_artifact_id || out.has(e.parent_artifact_id);
			const took = e.relation === 'extracted' || e.relation === 'unpacked';
			if (!from || !took || out.has(e.child_artifact_id)) continue;
			if (e.source_job_id === null || !jobs.has(e.source_job_id)) continue;
			out.add(e.child_artifact_id);
			grew = true;
		}
	}
	return out;
}

/** Addresses in the reports of plugins that read the file rather than ran it. */
export function addressSources(plugins: PluginView[]): AddressSource[] {
	return plugins.flatMap((p) => {
		if (p.synthesized || !p.report) return [];
		const strings = (p.report.sections ?? []).find((s) => s.id === 'static-strings');
		return (p.report.indicators ?? []).filter(isAddress).map((indicator) => ({
			indicator,
			report: pluginKey(p),
			by: pluginDisplayName(p),
			strings: strings?.id ?? null
		}));
	});
}

/** One topic's sections, split into the tables a component draws and the rest. */
function readTopic(topic: TopicView, loaded: FindingsInput['loaded']) {
	const tables: FindingTable[] = [];
	const parts: { view: ReportSectionView; blocks: Block[] }[] = [];
	const other: ReportSectionView[] = [];
	let loading = false;
	for (const s of topic.sections) {
		let view = s;
		if (s.omitted > 0) {
			const entry = loaded(s.pluginKey, s.id);
			if (entry?.section) view = sectionView(s, entry.section);
			else if (isNeeded(topic.id, s) && !entry?.error) {
				loading = true;
				continue;
			}
		}
		const found = new Set<Block>();
		for (const block of view.blocks) {
			const kind = tableKind(topic.id, block);
			// Collapsed: the plugin set these apart from its findings.
			if (!kind || block.type !== 'table' || (view.collapsed && kind !== 'metadata')) continue;
			tables.push(readTable(kind, block, s));
			found.add(block);
		}
		if (found.size === 0) other.push(view);
		else {
			parts.push({ view, blocks: view.blocks.filter((b) => !found.has(b)) });
		}
	}
	return { tables, parts, other, loading };
}

/** Whether a component already shows every indicator of a block that came with its table. */
function isShown(block: Block, values: ReadonlySet<string>): boolean {
	return block.type === 'iocs' && block.items.every((i) => values.has(i.value.toLowerCase()));
}

/** The finding components of a tab, by topic id. */
export function tabFindings(input: FindingsInput): Map<string, TopicFindings> {
	const { content, loaded, artifactHref } = input;
	const topics = new Map(
		content.topics.filter((t) => hasFindings(t.id)).map((t) => [t.id, readTopic(t, loaded)])
	);
	const tables = (id: string) => topics.get(id)?.tables ?? [];

	const run = new RunInfo(
		content.topics.flatMap((t) =>
			t.sections.flatMap((s) =>
				s.blocks.filter(isProcessTree).map((b) => ({
					key: s.pluginKey,
					graph: buildProcessGraph(b.nodes, { sampleName: input.sampleName })
				}))
			)
		)
	);
	align(
		run,
		[...topics.values()].flatMap((t) => t.tables)
	);

	const detected = tables('detections').filter((t) => t.kind === 'detections');
	const evidence = findEvidence(tables('registry'), tables('filesystem'));
	// The registry and files components mark what a rule matched on.
	const hits = new Map<string, string>();
	const fileHits = new Map<string, string>();
	for (const t of detected) {
		for (const row of t.rows) {
			const [pid, time, rule] = [text(row, 'pid'), text(row, 'first_seen'), text(row, 'rule')];
			const target = pid && time && rule ? evidence(t.report, pid, time)?.target : null;
			if (!target || !('set' in target)) continue;
			(target.set === 'registry' ? hits : fileHits).set(target.item, rule!);
		}
	}

	const files = writtenFiles(tables('filesystem'), run, input.kept, artifactHref);
	for (const i of files?.items ?? []) {
		const rule = fileHits.get(i.id);
		if (rule) Object.assign(i, { hit: rule, tone: 'hit', reason: `Detection: ${rule}` });
	}
	const network = destinations(tables('network'), run);
	const registry = registryValues(tables('registry'), run, hits);

	const activity = (pid: string): DetailRow[] => {
		const did = (set: FindingSet | null, topic: string, icon: string, one: string) => {
			const n = set?.items.filter((i) => i.actor?.pid === pid).length ?? 0;
			const anchor = content.topics.find((t) => t.id === topic)?.anchor;
			return n && anchor ? [{ icon, name: plural(n, one), href: `#section-${anchor}` }] : [];
		};
		return [
			...did(registry, 'registry', ICONS.registry, 'registry value'),
			...did(files, 'filesystem', ICONS.file, 'file'),
			...did(network, 'network', ICONS.globe, 'destination')
		];
	};
	const sets: Record<string, FindingSet | null> = {
		detections: detections(tables('detections'), { run, evidence, activity }),
		network: network ?? staticAddresses(input.addresses),
		filesystem: files,
		registry,
		embedded: filesInside(input.inside, artifactHref)
	};

	const values = new Set(
		tables('network').flatMap((t) => t.rows.map((r) => text(r, 'destination')?.toLowerCase() ?? ''))
	);
	const out = new Map<string, TopicFindings>();
	for (const topic of content.topics) {
		const set = sets[topic.id] ?? null;
		const read = topics.get(topic.id);
		if (!read) {
			if (set) out.set(topic.id, { set, loading: false, rest: topic.sections, run });
			continue;
		}
		if (read.loading) {
			out.set(topic.id, { set: null, loading: true, rest: [], run });
			continue;
		}
		const rest = [...read.other];
		for (const { view, blocks } of read.parts) {
			const left = blocks.filter((b) => !isShown(b, values));
			// Without a component its tables still have to show somewhere.
			if (!set) rest.push(view);
			else if (left.length || view.children.length) rest.push({ ...view, blocks: left });
		}
		// One collector's `no rule matched` beside another's matches is a footnote.
		const drawn = new Set(read.parts.map(({ view }) => `${view.pluginName}\n${view.id}`));
		const quiet = (s: ReportSectionView) =>
			!!set &&
			drawn.has(`${s.pluginName}\n${s.id}`) &&
			s.blocks.every((b) => b.type === 'markdown');
		rest.forEach((s, i) => {
			if (s.blocks.length && !s.omitted && quiet(s)) rest[i] = { ...s, collapsed: true };
		});
		// In the plugin's order again.
		const rank = new Map(topic.sections.map((s, i) => [s.anchor, i]));
		rest.sort((a, b) => rank.get(a.anchor)! - rank.get(b.anchor)!);
		out.set(topic.id, { set, loading: false, rest, run });
	}
	return out;
}

/** Ties each report's dates to its process tree's clock. */
function align(run: RunInfo, tables: FindingTable[]): void {
	const reports = new Map<string, { matches: TimeMatch[]; times: string[] }>();
	for (const t of tables) {
		const entry = reports.get(t.report) ?? { matches: [], times: [] };
		reports.set(t.report, entry);
		for (const row of t.rows) {
			const time = text(row, 'first_seen', 'time');
			if (!time) continue;
			entry.times.push(time);
			const name = text(row, 'destination', 'rule');
			if (name) entry.matches.push({ pid: text(row, 'pid'), name, time });
		}
	}
	for (const [key, { matches, times }] of reports) run.align(key, matches, times);
}

/**
 * What a detection matched on: the one change its process made at the very
 * same time in the same report. Several, and there is no telling which.
 */
function findEvidence(registry: FindingTable[], files: FindingTable[]) {
	const index = new Map<string, Map<string, Evidence>>();
	const add = (t: FindingTable, row: Record<string, unknown>, id: string, e: Evidence) => {
		const key = [t.report, text(row, 'pid'), text(row, 'time')].join('|');
		const found = index.get(key) ?? new Map<string, Evidence>();
		found.set(id, e);
		index.set(key, found);
	};
	const split = (path: string) => {
		const at = path.lastIndexOf('\\');
		return { name: path.slice(at + 1), sub: path.slice(0, Math.max(at, 0)) };
	};
	for (const t of registry) {
		for (const row of t.rows) {
			const key = text(row, 'key');
			if (!key) continue;
			const path = registryPath(key);
			const target = { set: 'registry' as const, item: path.toLowerCase() };
			add(t, row, path, { ...split(path), icon: ICONS.registry, target, where: 'Registry' });
		}
	}
	for (const t of files) {
		for (const row of t.rows) {
			const path = text(row, 'path')?.replace(/\\+$/, '');
			if (!path) continue;
			const target = { set: 'files' as const, item: shortPath(path).toLowerCase() };
			add(t, row, path, { ...split(path), icon: ICONS.file, target, where: 'Files' });
		}
	}
	return (report: string, pid: string, time: string): Evidence | null => {
		const found = index.get([report, pid, time].join('|'));
		return found?.size === 1 ? [...found.values()][0] : null;
	};
}
