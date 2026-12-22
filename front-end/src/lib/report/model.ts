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

/** The plugin's name as people read it. */
export function pluginLabel(p: PluginReportView): string {
	return p.report?.plugin.display_name || p.report?.plugin.id || p.plugin_name;
}

/** The plugin's name and version, for the source line beside its results. */
export function pluginSource(p: PluginReportView): string {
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
 * every plugin is static.
 */
export function pluginStages(
	plugins: PluginReportView[],
	tree: TaskTree | null,
	types: Map<string, PluginType> = new Map()
): Map<string, Stage> {
	const stages = new Map<string, Stage>();
	const detonated = tree?.jobs.some((j) => j.kind === 'detonation') ?? false;
	for (const p of plugins) {
		const type = types.get(p.plugin_name);
		const jobs = tree?.jobs.filter((j) => j.analyzer === p.plugin_name) ?? [];
		if (type === 'guest') {
			stages.set(p.plugin_name, 'dynamic');
		} else if (jobs.length > 0) {
			const dynamic = jobs.some((j) => j.stage === 'dynamic' || j.kind === 'detonation');
			stages.set(p.plugin_name, dynamic ? 'dynamic' : 'static');
		} else {
			stages.set(p.plugin_name, type === 'host' || !detonated ? 'static' : 'dynamic');
		}
	}
	return stages;
}

/** Stable element id for one section of a plugin's report. */
export function sectionAnchor(pluginName: string, sectionId: string): string {
	return `${pluginName}-${sectionId}`.replace(/[^A-Za-z0-9_-]+/g, '-');
}

/** The tab id of a view a plugin added to the report (`Report.views`). */
export function pluginTabId(pluginName: string, viewId: string): string {
	return `p:${pluginName}:${viewId}`;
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
function sectionTab(pluginName: string, s: Section, report: Report, stage: Stage): string {
	return s.view != null && (report.views ?? []).some((v) => v.id === s.view)
		? pluginTabId(pluginName, s.view)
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
export function pluginTabs(plugins: PluginReportView[]): PluginTab[] {
	const out: PluginTab[] = [];
	for (const p of plugins) {
		if (p.synthesized || !p.report) continue;
		const used = new Set((p.report.sections ?? []).filter(hasContent).map((s) => s.view));
		const seen = new Set<string>();
		for (const v of p.report.views ?? []) {
			if (seen.has(v.id) || !used.has(v.id)) continue;
			seen.add(v.id);
			out.push({
				id: pluginTabId(p.plugin_name, v.id),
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
	/** The plugin (and source) that produced it, for the chip beside the title. */
	source: string;
	/** Who produced it, briefly: the source, else the plugin. */
	by: string;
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
	label: string;
	/** What it said about the failure, if anything. */
	summary: string | null;
}

export interface TabContent {
	topics: TopicView[];
	failed: FailedView[];
}

type SectionOwner = Pick<ReportSectionView, 'pluginName' | 'source' | 'by' | 'artifacts'>;

/**
 * Section `s` of the plugin `owner` describes, as a tab shows it; also turns
 * a full report's section into the view of its outline (`owner`).
 */
export function sectionView(owner: SectionOwner, s: Section): ReportSectionView {
	return {
		pluginName: owner.pluginName,
		source: owner.source,
		by: owner.by,
		artifacts: owner.artifacts,
		id: s.id,
		anchor: sectionAnchor(owner.pluginName, s.id),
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
	plugins: PluginReportView[],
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
		const stage = stages.get(p.plugin_name) ?? 'static';
		const label = pluginLabel(p);
		const report = p.report;
		if (p.failed || !report) {
			if (p.failed && tab === stage) {
				failed.push({ key: p.plugin_name, pluginName: p.plugin_name, label, summary: null });
			}
			continue;
		}
		const sources = new Map((report.sources ?? []).map((s) => [s.id, s]));
		const all = (report.sections ?? []).filter(hasContent);
		if (tab === stage) {
			for (const src of sources.values()) {
				if (!src.failed || all.some((s) => s.source === src.id)) continue;
				failed.push({
					key: `${p.plugin_name}:${src.id}`,
					pluginName: p.plugin_name,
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
				source: versioned,
				by: label,
				artifacts: p.artifacts
			};
			add('summary', topicLabel('summary'), {
				...sectionView(owner, { id: 'summary', title: label }),
				blocks: [{ type: 'markdown', text: report.summary }]
			});
			continue;
		}
		for (const s of all) {
			if (sectionTab(p.plugin_name, s, report, stage) !== tab) continue;
			const src = s.source != null ? sources.get(s.source) : undefined;
			const by = s.source != null ? (src ? sourceLabel(src) : s.source) : label;
			const owner = {
				pluginName: p.plugin_name,
				source: s.source != null ? `${label} · ${by}` : versioned,
				by,
				artifacts: p.artifacts
			};
			if (s.topic) add(s.topic, topicLabel(s.topic), sectionView(owner, s));
			else add(`by:${p.plugin_name}:${s.source ?? ''}`, by, sectionView(owner, s));
		}
	}
	const firstSeen = new Map([...topics.keys()].map((id, i) => [id, i]));
	const rank = (t: TopicView) =>
		t.id === LAST_TOPIC
			? Number.MAX_SAFE_INTEGER
			: (topicRank(t.id) ?? TOPICS.length + (firstSeen.get(t.id) ?? 0));
	return { topics: [...topics.values()].sort((a, b) => rank(a) - rank(b)), failed };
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

export function aiSummary(plugins: PluginReportView[]): AiSummary | null {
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
export function signals(plugins: PluginReportView[]): Signal[] {
	const out: Signal[] = [];
	for (const p of plugins) {
		if (p.synthesized || !p.report) continue;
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
				const key = source ?? '';
				let set = bySource.get(key);
				if (!set) bySource.set(key, (set = new Set()));
				set.add(severity);
				raised.add(severity);
				out.push({
					severity,
					title: b.text,
					pluginName: p.plugin_name,
					pluginLabel: labelFor(source),
					sectionTitle: s.title,
					anchor: sectionAnchor(p.plugin_name, s.id)
				});
			}
			for (const c of s.children ?? []) collect(c, source);
		};
		for (const s of sections) collect(s, s.source);
		const nonEmpty = sections.filter(hasContent);
		const fallbackAnchor = nonEmpty[0]
			? sectionAnchor(p.plugin_name, nonEmpty[0].id)
			: sectionAnchor(p.plugin_name, 'summary');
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
				anchor: first ? sectionAnchor(p.plugin_name, first.id) : fallbackAnchor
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
export function findingSources(plugins: PluginReportView[]): {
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
export function scoreRows(plugins: PluginReportView[]): ScoreRow[] {
	const rank: Record<Classification, number> = {
		malicious: 0,
		suspicious: 1,
		unknown: 2,
		clean: 3
	};
	return plugins
		.filter((p) => !p.synthesized)
		.map((p) => ({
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
