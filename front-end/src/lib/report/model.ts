import type {
	ArtifactLink,
	Block,
	Classification,
	Indicator,
	PluginReportView,
	PluginType,
	Report,
	ReportSource,
	Section,
	TaskTree,
	Ttp
} from '#lib/api/types.ts';
import { LAST_TOPIC, TOPICS, topicLabel, topicRank } from './topics.ts';
import { kindCategory } from '#lib/indicators/kinds.ts';

/**
 * Which analysis tab a plugin's results belong to: `static` for plugins that
 * read the file on the host, `dynamic` for plugins that watched it run.
 */
export type Stage = 'static' | 'dynamic';

/**
 * A plugin's report as the report page shows it. `artifactId` is set on a
 * report about run data of the shown sample: a collector bundle or network
 * capture its detonation produced, analysed as an artifact of its own.
 * `artifactLabel` names what produced that artifact.
 */
export type PluginView = PluginReportView & { artifactId?: number; artifactLabel?: string };

/**
 * A report's identity on the page: the plugin's name, with `@<artifact>` for
 * a run-data report, since one plugin can report on several bundles.
 */
export function pluginKey(p: PluginView): string {
	return p.artifactId === undefined ? p.plugin_name : `${p.plugin_name}@${p.artifactId}`;
}

/** The plugin's own name as people read it. */
export function pluginDisplayName(p: PluginReportView): string {
	return p.report?.plugin.display_name || p.report?.plugin.id || p.plugin_name;
}

/** The plugin's name as people read it, with the run data it read, if any. */
export function pluginLabel(p: PluginView): string {
	const name = pluginDisplayName(p);
	return p.artifactLabel ? `${name} · ${p.artifactLabel}` : name;
}

/** The plugin's name and version, for the source line beside its results. */
export function pluginSource(p: PluginView): string {
	const version = p.report?.plugin.version;
	return version ? `${pluginLabel(p)} v${version}` : pluginLabel(p);
}

/** A sub-analyzer's name as people read it. */
export function sourceLabel(s: ReportSource): string {
	return s.display_name || s.id;
}

/**
 * The tab each plugin's results go in.
 *
 * A guest plugin runs inside the detonation, so it is dynamic. A host plugin
 * has a job of its own whose stage says where it ran; without one it is
 * static. When plugin types are unknown, a plugin without a job is taken to
 * be a guest plugin if the run detonated, since guest plugins report through
 * the detonation job. Without a tree (combined view, or not loaded yet)
 * every plugin is static. A run-data report reads what the detonation
 * produced, so it is dynamic. Keyed by [`pluginKey`].
 */
export function pluginStages(
	plugins: PluginView[],
	tree: TaskTree | null,
	types: Map<string, PluginType> = new Map()
): Map<string, Stage> {
	const stages = new Map<string, Stage>();
	const detonated = tree?.jobs.some((j) => j.kind === 'detonation') ?? false;
	for (const p of plugins) {
		const key = pluginKey(p);
		const type = types.get(p.plugin_name);
		const jobs = tree?.jobs.filter((j) => j.analyzer === p.plugin_name) ?? [];
		if (type === 'guest' || p.artifactId !== undefined) {
			stages.set(key, 'dynamic');
		} else if (jobs.length > 0) {
			const dynamic = jobs.some((j) => j.stage === 'dynamic' || j.kind === 'detonation');
			stages.set(key, dynamic ? 'dynamic' : 'static');
		} else {
			stages.set(key, type === 'host' || !detonated ? 'static' : 'dynamic');
		}
	}
	return stages;
}

/** Stable element id for one section of a report, by its [`pluginKey`]. */
export function sectionAnchor(key: string, sectionId: string): string {
	return `${key}-${sectionId}`.replace(/[^A-Za-z0-9_-]+/g, '-');
}

/** The tab id of a view a report added (`Report.views`), by its [`pluginKey`]. */
export function pluginTabId(key: string, viewId: string): string {
	return `p:${key}:${viewId}`;
}

/** Whether a section, or one nested in it, has anything to show. */
function hasContent(s: Section): boolean {
	return (
		(s.blocks ?? []).length > 0 ||
		(s.omitted_blocks ?? 0) > 0 ||
		(s.children ?? []).some(hasContent)
	);
}

/**
 * The tab a plugin's top-level section goes in: the view it names when the
 * report declares that view, else the plugin's stage.
 */
function sectionTab(key: string, s: Section, report: Report, stage: Stage): string {
	return s.view != null && (report.views ?? []).some((v) => v.id === s.view)
		? pluginTabId(key, s.view)
		: stage;
}

/** A view a plugin added to the report, shown as a tab of its own. */
export interface PluginTab {
	id: string;
	label: string;
	/** Icon name the plugin asked for, if any. */
	icon: string | null;
	pluginName: string;
}

/**
 * The views plugins added, in plugin order then report order. A view that no
 * section with content joins is left out, and so is a repeated view id.
 */
export function pluginTabs(plugins: PluginView[]): PluginTab[] {
	const out: PluginTab[] = [];
	for (const p of plugins) {
		if (p.synthesized || !p.report) continue;
		const used = new Set((p.report.sections ?? []).filter(hasContent).map((s) => s.view));
		const seen = new Set<string>();
		for (const v of p.report.views ?? []) {
			if (seen.has(v.id) || !used.has(v.id)) continue;
			seen.add(v.id);
			out.push({
				id: pluginTabId(pluginKey(p), v.id),
				label: v.title,
				icon: v.icon ?? null,
				pluginName: p.plugin_name
			});
		}
	}
	return out;
}

/** One section of one plugin's report, as a tab shows it. */
export interface ReportSectionView {
	/** The section's id in its report. */
	id: string;
	/** Element id, unique on the page. */
	anchor: string;
	title: string;
	pluginName: string;
	/** The [`pluginKey`] of the report it is in. */
	pluginKey: string;
	/** The plugin (and source) that produced it, for the chip beside the title. */
	source: string;
	/** Who produced it, briefly: the source, else the plugin. */
	by: string;
	/** Id of the `Report.sources` entry it is from; null for a plugin's own section. */
	sourceId: string | null;
	/** The section starts collapsed. */
	collapsed: boolean;
	blocks: Block[];
	/** Blocks an outline report left out: the full report has more to show. */
	omitted: number;
	/** Nested sections with content, shown after the blocks. */
	children: ReportSectionView[];
	/** Files the plugin produced, for image and download blocks. */
	artifacts: ArtifactLink[];
}

/** One topic of a tab: every plugin's sections about it. */
export interface TopicView {
	id: string;
	/** Element id, unique on the page. */
	anchor: string;
	label: string;
	sections: ReportSectionView[];
}

/** A plugin, or one source of a bundling plugin, that produced no results. */
export interface FailedView {
	key: string;
	pluginName: string;
	/** The [`pluginKey`] of the report. */
	pluginKey: string;
	label: string;
	/** What it said about the failure, if anything. */
	summary: string | null;
}

export interface TabContent {
	topics: TopicView[];
	failed: FailedView[];
}

type SectionOwner = Pick<
	ReportSectionView,
	'pluginName' | 'pluginKey' | 'source' | 'by' | 'sourceId' | 'artifacts'
>;

/**
 * Section `s` of the plugin `owner` describes, as a tab shows it; also turns
 * a full report's section into the view of its outline (`owner`).
 */
export function sectionView(owner: SectionOwner, s: Section): ReportSectionView {
	return {
		pluginName: owner.pluginName,
		pluginKey: owner.pluginKey,
		source: owner.source,
		by: owner.by,
		sourceId: owner.sourceId,
		artifacts: owner.artifacts,
		id: s.id,
		anchor: sectionAnchor(owner.pluginKey, s.id),
		title: s.title,
		collapsed: !!s.collapsed,
		blocks: s.blocks ?? [],
		omitted: s.omitted_blocks ?? 0,
		children: (s.children ?? []).filter(hasContent).map((c) => sectionView(owner, c))
	};
}

/**
 * One tab (a stage, or a view a plugin added): every plugin's sections in it,
 * grouped by topic. A plugin's top-level sections go in the view they name,
 * else in the plugin's stage. A section without a topic goes under its
 * source's name, or its plugin's. Topics come in the well-known order, then
 * the others as they first appear, diagnostics last. In its stage tab a
 * plugin that only sent a summary shows it under File summary, and a failed
 * plugin, or a failed source without sections, is listed as failed.
 * The AI summary plugin is left out: the Overview shows it.
 */
export function tabContent(
	plugins: PluginView[],
	stages: Map<string, Stage>,
	tab: string
): TabContent {
	const topics = new Map<string, TopicView>();
	const failed: FailedView[] = [];
	const add = (id: string, label: string, view: ReportSectionView) => {
		let topic = topics.get(id);
		if (!topic) {
			const anchor = `topic-${id}`.replace(/[^A-Za-z0-9_-]+/g, '-');
			topic = { id, anchor, label, sections: [] };
			topics.set(id, topic);
		}
		topic.sections.push(view);
	};
	for (const p of plugins) {
		if (p.synthesized) continue;
		const key = pluginKey(p);
		const stage = stages.get(key) ?? 'static';
		const label = pluginLabel(p);
		const report = p.report;
		if (p.failed || !report) {
			if (p.failed && tab === stage) {
				failed.push({ key, pluginName: p.plugin_name, pluginKey: key, label, summary: null });
			}
			continue;
		}
		const sources = new Map((report.sources ?? []).map((s) => [s.id, s]));
		const all = (report.sections ?? []).filter(hasContent);
		if (tab === stage) {
			for (const src of sources.values()) {
				if (!src.failed || all.some((s) => s.source === src.id)) continue;
				failed.push({
					key: `${key}:${src.id}`,
					pluginName: p.plugin_name,
					pluginKey: key,
					label: `${label} · ${sourceLabel(src)}`,
					summary: src.summary ?? null
				});
			}
		}
		const versioned = report.plugin.version ? `${label} v${report.plugin.version}` : label;
		if (all.length === 0) {
			if (tab !== stage || !report.summary) continue;
			const owner = {
				pluginName: p.plugin_name,
				pluginKey: key,
				source: versioned,
				by: label,
				sourceId: null,
				artifacts: p.artifacts
			};
			add('summary', topicLabel('summary'), {
				...sectionView(owner, { id: 'summary', title: label }),
				blocks: [{ type: 'markdown', text: report.summary }]
			});
			continue;
		}
		for (const s of all) {
			if (sectionTab(key, s, report, stage) !== tab) continue;
			const src = s.source != null ? sources.get(s.source) : undefined;
			const by = s.source != null ? (src ? sourceLabel(src) : s.source) : label;
			const owner = {
				pluginName: p.plugin_name,
				pluginKey: key,
				source: s.source != null ? `${label} · ${by}` : versioned,
				by,
				sourceId: s.source ?? null,
				artifacts: p.artifacts
			};
			if (s.topic) add(s.topic, topicLabel(s.topic), sectionView(owner, s));
			else add(`by:${key}:${s.source ?? ''}`, by, sectionView(owner, s));
		}
	}
	const firstSeen = new Map([...topics.keys()].map((id, i) => [id, i]));
	const rank = (t: TopicView) =>
		t.id === LAST_TOPIC
			? Number.MAX_SAFE_INTEGER
			: (topicRank(t.id) ?? TOPICS.length + (firstSeen.get(t.id) ?? 0));
	return { topics: [...topics.values()].sort((a, b) => rank(a) - rank(b)), failed };
}

/** A report with results in a tab, as the plugin filter lists it. */
export interface TabSource {
	/** Its [`pluginKey`]. */
	key: string;
	label: string;
	/** The plugin's own name; the same for each report of one that ran more than once. */
	plugin: string;
	/** The run data it read, if any. */
	input: string | null;
	/** How many sections it has in the tab. */
	sections: number;
}

/** The reports with sections in, or failures listed by, a tab, in plugin order. */
export function tabSources(plugins: PluginView[], content: TabContent): TabSource[] {
	const keys = new Set([
		...flattenSections(content.topics).map((s) => s.pluginKey),
		...content.failed.map((f) => f.pluginKey)
	]);
	const sections = content.topics.flatMap((t) => t.sections);
	return plugins
		.filter((p) => keys.has(pluginKey(p)))
		.map((p) => ({
			key: pluginKey(p),
			label: pluginLabel(p),
			plugin: pluginDisplayName(p),
			input: p.artifactLabel ?? null,
			sections: sections.filter((s) => s.pluginKey === pluginKey(p)).length
		}));
}

/** The tab's reports by plugin, in order: one that ran twice is one entry. */
export function sourcesByPlugin(sources: TabSource[]): { plugin: string; sources: TabSource[] }[] {
	const out: { plugin: string; sources: TabSource[] }[] = [];
	for (const s of sources) {
		const group = out.find((g) => g.plugin === s.plugin);
		if (group) group.sources.push(s);
		else out.push({ plugin: s.plugin, sources: [s] });
	}
	return out;
}

/** The reports that gave indicators or techniques, for the Indicators tab's plugin filter. */
export function findingTabSources(plugins: PluginView[]): TabSource[] {
	const count = (p: PluginView) =>
		(p.report?.indicators?.length ?? 0) + (p.report?.ttps?.length ?? 0);
	return plugins
		.filter((p) => count(p) > 0)
		.map((p) => ({
			key: pluginKey(p),
			label: pluginLabel(p),
			plugin: pluginDisplayName(p),
			input: p.artifactLabel ?? null,
			sections: count(p)
		}));
}

/** The run's indicators and techniques that the `shown` reports gave; all of them for null. */
export function shownFindings(
	indicators: Indicator[],
	ttps: Ttp[],
	plugins: PluginView[],
	shown: ReadonlySet<string> | null
): { indicators: Indicator[]; ttps: Ttp[] } {
	if (!shown) return { indicators, ttps };
	const kept = plugins.filter((p) => shown.has(pluginKey(p)));
	const values = new Set(
		kept.flatMap((p) => (p.report?.indicators ?? []).map((i) => `${i.kind}\u001f${i.value}`))
	);
	const ids = new Set(kept.flatMap((p) => (p.report?.ttps ?? []).map((t) => t.id)));
	return {
		indicators: indicators.filter((i) => values.has(`${i.kind}\u001f${i.value}`)),
		ttps: ttps.filter((t) => ids.has(t.id))
	};
}

/**
 * The plugins that made a run's files, for the Artifacts tab's plugin filter,
 * keyed by plugin name; `producers` has each file's, null for none.
 */
export function producerSources(
	producers: (string | null)[],
	name: (plugin: string) => string
): TabSource[] {
	const counts = new Map<string, number>();
	for (const p of producers) if (p) counts.set(p, (counts.get(p) ?? 0) + 1);
	return [...counts].map(([key, n]) => ({
		key,
		label: name(key),
		plugin: name(key),
		input: null,
		sections: n
	}));
}

/**
 * The reports a `?show=` filter keeps: null for all of them, which is also
 * what an empty filter means.
 */
export function parseShown(value: string | null): Set<string> | null {
	const keys = (value ?? '').split(',').filter(Boolean);
	return keys.length > 0 ? new Set(keys) : null;
}

/** A filter keeping `keys` of a tab's `sources`: none, or all of them, is no filter. */
export function keepShown(keys: Iterable<string>, sources: TabSource[]): string[] | null {
	const kept = new Set(keys);
	const out = sources.map((s) => s.key).filter((k) => kept.has(k));
	return out.length === 0 || out.length === sources.length ? null : out;
}

/**
 * The filter after ticking or unticking reports `keys` among a tab's
 * `sources`: unticks them when all of them are shown.
 */
export function toggleShown(
	shown: ReadonlySet<string> | null,
	keys: string[],
	sources: TabSource[]
): string[] | null {
	const next = new Set(shown ?? sources.map((s) => s.key));
	const untick = keys.every((k) => next.has(k));
	for (const k of keys) {
		if (untick) next.delete(k);
		else next.add(k);
	}
	return keepShown(next, sources);
}

/** What the filter shows, in words. */
export function shownLabel(shown: ReadonlySet<string> | null, sources: TabSource[]): string {
	const on = shown ? sources.filter((s) => shown.has(s.key)) : sources;
	if (on.length === sources.length) return 'All plugins';
	const whole = sourcesByPlugin(sources).find(
		(g) => g.sources.length === on.length && g.sources.every((s) => on.includes(s))
	);
	if (whole) return whole.plugin;
	if (on.length === 1) return on[0].label;
	if (on.length === sources.length - 1) {
		return `All but ${sources.find((s) => !on.includes(s))?.label}`;
	}
	return `${on.length} of ${sources.length} results`;
}

/** Every section of the topics, nested ones after their parent. */
export function flattenSections(topics: TopicView[]): ReportSectionView[] {
	const out: ReportSectionView[] = [];
	const walk = (s: ReportSectionView) => {
		out.push(s);
		s.children.forEach(walk);
	};
	for (const t of topics) t.sections.forEach(walk);
	return out;
}

/** The AI plugin's recap of the results, shown at the top of the Overview. */
export interface AiSummary {
	text: string;
	source: string;
	pluginName: string;
}

export function aiSummary(plugins: PluginView[]): AiSummary | null {
	const p = plugins.find((x) => x.synthesized && x.report?.summary);
	if (!p?.report?.summary) return null;
	return { text: p.report.summary, source: pluginSource(p), pluginName: p.plugin_name };
}

export type SignalSeverity = 'malicious' | 'suspicious' | 'info';

/** One thing the analysis noticed, with where it came from. */
export interface Signal {
	severity: SignalSeverity;
	title: string;
	pluginName: string;
	/** The plugin, and the source within it when it bundles several. */
	pluginLabel: string;
	sectionTitle: string;
	/** Element id of the section it points at. */
	anchor: string;
}

const CALLOUT_SEVERITY: Partial<Record<string, SignalSeverity>> = {
	error: 'malicious',
	warn: 'suspicious',
	info: 'info',
	success: 'info'
};

const VERDICT_SEVERITY: Partial<Record<Classification, SignalSeverity>> = {
	malicious: 'malicious',
	suspicious: 'suspicious'
};

/**
 * The analysis's signals: every callout a plugin raised, nested sections
 * included, by its level (notes are remarks about the analysis, not
 * signals). A malicious or suspicious verdict that no callout at its own
 * severity explains adds its summary, so no verdict goes unexplained: for a
 * plugin with sources, each source's verdict is checked against the callouts
 * in that source's sections, then the plugin's aggregate verdict against
 * everything the plugin raised.
 */
export function signals(plugins: PluginView[]): Signal[] {
	const out: Signal[] = [];
	for (const p of plugins) {
		if (p.synthesized || !p.report) continue;
		const key = pluginKey(p);
		const label = pluginLabel(p);
		const sections = p.report.sections ?? [];
		const sources = p.report.sources ?? [];
		const labelFor = (sourceId: string | undefined): string => {
			if (sourceId == null) return label;
			const src = sources.find((x) => x.id === sourceId);
			return `${label} · ${src ? sourceLabel(src) : sourceId}`;
		};
		// Severities raised per source id ('' for sections without one), and overall.
		const bySource = new Map<string, Set<SignalSeverity>>();
		const raised = new Set<SignalSeverity>();
		// Nested sections belong to their top-level section's source.
		const collect = (s: Section, source: string | undefined) => {
			for (const b of s.blocks ?? []) {
				if (b.type !== 'callout') continue;
				const severity = CALLOUT_SEVERITY[b.level];
				if (!severity) continue;
				const sourceKey = source ?? '';
				let set = bySource.get(sourceKey);
				if (!set) bySource.set(sourceKey, (set = new Set()));
				set.add(severity);
				raised.add(severity);
				out.push({
					severity,
					title: b.text,
					pluginName: p.plugin_name,
					pluginLabel: labelFor(source),
					sectionTitle: s.title,
					anchor: sectionAnchor(key, s.id)
				});
			}
			for (const c of s.children ?? []) collect(c, source);
		};
		for (const s of sections) collect(s, s.source);
		const nonEmpty = sections.filter(hasContent);
		const fallbackAnchor = nonEmpty[0]
			? sectionAnchor(key, nonEmpty[0].id)
			: sectionAnchor(key, 'summary');
		for (const src of sources) {
			const severity = VERDICT_SEVERITY[src.verdict?.classification ?? 'unknown'];
			if (!severity || !src.summary || bySource.get(src.id)?.has(severity)) continue;
			const first = nonEmpty.find((s) => s.source === src.id);
			raised.add(severity);
			out.push({
				severity,
				title: src.summary,
				pluginName: p.plugin_name,
				pluginLabel: labelFor(src.id),
				sectionTitle: first?.title ?? sourceLabel(src),
				anchor: first ? sectionAnchor(key, first.id) : fallbackAnchor
			});
		}
		const fromVerdict = VERDICT_SEVERITY[p.report.verdict?.classification ?? 'unknown'];
		if (fromVerdict && p.report.summary && !raised.has(fromVerdict)) {
			out.push({
				severity: fromVerdict,
				title: p.report.summary,
				pluginName: p.plugin_name,
				pluginLabel: label,
				sectionTitle: nonEmpty[0]?.title ?? label,
				anchor: fallbackAnchor
			});
		}
	}
	return out;
}

/** The first block of `type` matching `where` among the given sections, with its section. */
export function findBlock<T extends Block['type']>(
	sections: ReportSectionView[],
	type: T,
	where: (block: Extract<Block, { type: T }>) => boolean = () => true
): { block: Extract<Block, { type: T }>; section: ReportSectionView } | null {
	for (const section of sections) {
		const block = section.blocks.find(
			(b): b is Extract<Block, { type: T }> =>
				b.type === type && where(b as Extract<Block, { type: T }>)
		);
		if (block) return { block, section };
	}
	return null;
}

/** Whether a block is a process tree, the default style: a `plain` tree is some other hierarchy. */
export function isProcessTree(b: Block): b is Extract<Block, { type: 'tree' }> {
	return b.type === 'tree' && (b.style ?? 'process') === 'process';
}

/** Every image a plugin attached, such as screenshots, with its section. */
export function findImages(
	sections: ReportSectionView[]
): { artifact: string; caption?: string; section: ReportSectionView }[] {
	const out: { artifact: string; caption?: string; section: ReportSectionView }[] = [];
	for (const section of sections) {
		for (const b of section.blocks) {
			if (b.type === 'image') out.push({ artifact: b.artifact, caption: b.caption, section });
		}
	}
	return out;
}

/** Hosts the sample talked to: the domain, IP and URL indicators, de-duplicated. */
export function networkHosts(indicators: Indicator[]): Indicator[] {
	const seen = new Set<string>();
	return indicators.filter((i) => {
		if (kindCategory(i.kind) !== 'network') return false;
		if (!/(ipv4|ipv6|domain|url)$/.test(i.kind)) return false;
		if (seen.has(i.value)) return false;
		seen.add(i.value);
		return true;
	});
}

/** Which plugin reported each indicator value and technique id, for "Seen by" columns. */
export function findingSources(plugins: PluginView[]): {
	indicators: Map<string, string>;
	ttps: Map<string, string>;
} {
	const indicators = new Map<string, string>();
	const ttps = new Map<string, string>();
	for (const p of plugins) {
		if (!p.report) continue;
		const label = pluginLabel(p);
		for (const i of p.report.indicators ?? []) {
			if (!indicators.has(i.value)) indicators.set(i.value, label);
		}
		for (const t of p.report.ttps ?? []) {
			if (!ttps.has(t.id)) ttps.set(t.id, label);
		}
	}
	return { indicators, ttps };
}

/** A source of a bundling plugin, under its plugin in the score breakdown. */
export interface ScoreSourceRow {
	id: string;
	label: string;
	classification: Classification | null;
	score: number | null;
	failed: boolean;
}

/** One row of the score breakdown: a plugin and the verdict it gave. */
export interface ScoreRow {
	/** The [`pluginKey`] of its report. */
	key: string;
	pluginName: string;
	label: string;
	source: string;
	classification: Classification | null;
	score: number | null;
	failed: boolean;
	/** The plugin's sources in report order; empty for a single-tool plugin. */
	sources: ScoreSourceRow[];
}

/** Every plugin's verdict, worst first, failed plugins last. */
export function scoreRows(plugins: PluginView[]): ScoreRow[] {
	const rank: Record<Classification, number> = {
		malicious: 0,
		suspicious: 1,
		unknown: 2,
		clean: 3
	};
	return plugins
		.filter((p) => !p.synthesized)
		.map((p) => ({
			key: pluginKey(p),
			pluginName: p.plugin_name,
			label: pluginLabel(p),
			source: pluginSource(p),
			classification: p.report?.verdict?.classification ?? null,
			score: p.report?.verdict?.score ?? null,
			failed: !!p.failed,
			sources: (p.report?.sources ?? []).map((s) => ({
				id: s.id,
				label: s.version ? `${sourceLabel(s)} v${s.version}` : sourceLabel(s),
				classification: s.verdict?.classification ?? null,
				score: s.verdict?.score ?? null,
				failed: !!s.failed
			}))
		}))
		.sort((a, b) => {
			if (a.failed !== b.failed) return a.failed ? 1 : -1;
			const ra = a.classification ? rank[a.classification] : 4;
			const rb = b.classification ? rank[b.classification] : 4;
			return ra - rb || (b.score ?? 0) - (a.score ?? 0);
		});
}

/** Techniques de-duplicated by id, keeping the first evidence seen. */
export function uniqueTtps(ttps: Ttp[]): Ttp[] {
	const seen = new Set<string>();
	return ttps.filter((t) => (seen.has(t.id) ? false : (seen.add(t.id), true)));
}
