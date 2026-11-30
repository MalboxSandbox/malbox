import type {
	ArtifactLink,
	Block,
	Classification,
	Indicator,
	PluginReportView,
	PluginType,
	TaskTree,
	Ttp
} from '#lib/api/types.ts';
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

/** One section of one plugin's report, as an analysis tab shows it. */
export interface ReportSectionView {
	/** Element id, unique on the page. */
	anchor: string;
	title: string;
	pluginName: string;
	source: string;
	blocks: Block[];
	/** Files the plugin produced, for image and download blocks. */
	artifacts: ArtifactLink[];
}

/** A plugin whose job failed, shown as an empty state in its tab. */
export interface FailedPluginView {
	anchor: string;
	pluginName: string;
	label: string;
	source: string;
}

export interface StageContent {
	sections: ReportSectionView[];
	failed: FailedPluginView[];
}

/**
 * The sections of every plugin in one tab, in plugin order. A plugin that
 * only sent a summary gets one section holding it, titled with its name.
 * The AI summary plugin is left out: the Overview shows it.
 */
export function stageContent(
	plugins: PluginReportView[],
	stages: Map<string, Stage>,
	stage: Stage
): StageContent {
	const sections: ReportSectionView[] = [];
	const failed: FailedPluginView[] = [];
	for (const p of plugins) {
		if (p.synthesized || stages.get(p.plugin_name) !== stage) continue;
		if (p.failed || !p.report) {
			if (p.failed) {
				failed.push({
					anchor: sectionAnchor(p.plugin_name, 'failed'),
					pluginName: p.plugin_name,
					label: pluginLabel(p),
					source: pluginSource(p)
				});
			}
			continue;
		}
		const own = (p.report.sections ?? []).filter((s) => (s.blocks ?? []).length > 0);
		if (own.length === 0) {
			if (!p.report.summary) continue;
			sections.push({
				anchor: sectionAnchor(p.plugin_name, 'summary'),
				title: pluginLabel(p),
				pluginName: p.plugin_name,
				source: pluginSource(p),
				blocks: [{ type: 'markdown', text: p.report.summary }],
				artifacts: p.artifacts
			});
			continue;
		}
		for (const s of own) {
			sections.push({
				anchor: sectionAnchor(p.plugin_name, s.id),
				title: s.title,
				pluginName: p.plugin_name,
				source: pluginSource(p),
				blocks: s.blocks ?? [],
				artifacts: p.artifacts
			});
		}
	}
	return { sections, failed };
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
	pluginLabel: string;
	sectionTitle: string;
	stage: Stage;
	anchor: string;
}

const CALLOUT_SEVERITY: Record<string, SignalSeverity> = {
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
 * The analysis's signals: every callout a plugin raised, by its level. A
 * plugin with a malicious or suspicious verdict and no callout of its own
 * adds its summary instead, so no verdict goes unexplained.
 */
export function signals(plugins: PluginReportView[], stages: Map<string, Stage>): Signal[] {
	const out: Signal[] = [];
	for (const p of plugins) {
		if (p.synthesized || !p.report) continue;
		const stage = stages.get(p.plugin_name) ?? 'static';
		const label = pluginLabel(p);
		const sections = p.report.sections ?? [];
		let raised = false;
		for (const s of sections) {
			for (const b of s.blocks ?? []) {
				if (b.type !== 'callout') continue;
				raised = true;
				out.push({
					severity: CALLOUT_SEVERITY[b.level] ?? 'info',
					title: b.text,
					pluginLabel: label,
					sectionTitle: s.title,
					stage,
					anchor: sectionAnchor(p.plugin_name, s.id)
				});
			}
		}
		const fromVerdict = VERDICT_SEVERITY[p.report.verdict?.classification ?? 'unknown'];
		if (!raised && fromVerdict && p.report.summary) {
			const first = sections.find((s) => (s.blocks ?? []).length > 0);
			out.push({
				severity: fromVerdict,
				title: p.report.summary,
				pluginLabel: label,
				sectionTitle: first?.title ?? label,
				stage,
				anchor: first
					? sectionAnchor(p.plugin_name, first.id)
					: sectionAnchor(p.plugin_name, 'summary')
			});
		}
	}
	return out;
}

/** The first block of `type` among the given sections, with the section it is in. */
export function findBlock<T extends Block['type']>(
	sections: ReportSectionView[],
	type: T
): { block: Extract<Block, { type: T }>; section: ReportSectionView } | null {
	for (const section of sections) {
		const block = section.blocks.find((b) => b.type === type);
		if (block) return { block: block as Extract<Block, { type: T }>, section };
	}
	return null;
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

/** One row of the score breakdown: a plugin and the verdict it gave. */
export interface ScoreRow {
	pluginName: string;
	label: string;
	source: string;
	classification: Classification | null;
	score: number | null;
	failed: boolean;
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
			failed: !!p.failed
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
