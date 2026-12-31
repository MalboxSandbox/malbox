import type { TaskGap, TaskSummary, TaskTree } from '#lib/api/types.ts';
import { gapLabel } from '#lib/jobs/outcomes.ts';
import type { ReportSectionView } from './model.ts';

/** Gaps with the same reason and the same setting to raise, as one entry of the report's banner. */
export interface GapGroup {
	key: string;
	label: string;
	/** The setting that raises the limit, when one does. */
	setting: string | null;
	gaps: TaskGap[];
}

/** How many groups the banner lists before folding the rest. */
export const GROUPS_SHOWN = 3;

/** The gaps by reason and setting, in the order the reasons first appear. */
export function groupGaps(gaps: TaskGap[]): GapGroup[] {
	const groups = new Map<string, GapGroup>();
	for (const gap of gaps) {
		const setting = gap.setting ?? null;
		const key = `${gap.kind}:${gap.code}:${setting ?? ''}`;
		const group = groups.get(key);
		if (group) group.gaps.push(gap);
		else groups.set(key, { key, label: gapLabel(gap), setting, gaps: [gap] });
	}
	return [...groups.values()];
}

/**
 * How many items a gap affects, in words. Null when there is no count, for a
 * single job or file, and when the message already says the number.
 */
export function gapCount(gap: TaskGap): string | null {
	const { count } = gap;
	if (count === undefined || (count === 1 && gap.kind !== 'gap')) return null;
	const numbers: string[] =
		gap.message.replace(/(\d)[,\u202f ](?=\d{3})/g, '$1').match(/\d+/g) ?? [];
	if (numbers.includes(String(count))) return null;
	const n = count.toLocaleString('en-US');
	switch (gap.kind) {
		case 'gap':
			return `${n} affected`;
		case 'artifact_dropped':
			return `${n} files`;
		case 'canceled':
			return gap.plugin ? `${n} jobs` : `${n} files`;
		default:
			return `${n} jobs`;
	}
}

/**
 * The `pluginKey` of the report a gap is about: the plugin's own for the
 * sample, else the one on the artifact it read. Null for work that left no
 * report.
 */
export function gapReportKey(gap: TaskGap, rootId: number | null): string | null {
	if (gap.kind !== 'gap' || !gap.plugin) return null;
	return gap.artifact_id === undefined || gap.artifact_id === rootId
		? gap.plugin
		: `${gap.plugin}@${gap.artifact_id}`;
}

/**
 * The sections gaps concern, by anchor: the section a gap names, or every
 * top-level section of the source it names when it names no section.
 */
export function gappedSections(
	gaps: TaskGap[],
	sections: ReportSectionView[],
	rootId: number | null
): Map<string, TaskGap[]> {
	const out = new Map<string, TaskGap[]>();
	const byReport = new Map<string, TaskGap[]>();
	for (const gap of gaps) {
		const key = gapReportKey(gap, rootId);
		if (key === null || (!gap.section && !gap.source)) continue;
		byReport.set(key, [...(byReport.get(key) ?? []), gap]);
	}
	const walk = (s: ReportSectionView, top: boolean) => {
		const found = (byReport.get(s.pluginKey) ?? []).filter((g) =>
			g.section ? g.section === s.id : top && g.source === s.sourceId
		);
		if (found.length > 0) out.set(s.anchor, found);
		s.children.forEach((c) => walk(c, false));
	};
	if (byReport.size > 0) sections.forEach((s) => walk(s, true));
	return out;
}

/** What is missing, for the marker on a section. */
export function gapReason(gaps: TaskGap[]): string {
	return gaps.map((g) => `${gapLabel(g)}: ${g.message}`).join('\n');
}

/**
 * Files whose own analysis is incomplete. A gap that stands for several jobs
 * or files names none of them, so those are looked up by its reason.
 */
export function gappedArtifacts(tree: TaskTree): Set<number> {
	const out = new Set<number>();
	for (const gap of tree.gaps) {
		if (gap.artifact_id !== undefined) {
			out.add(gap.artifact_id);
			continue;
		}
		const { kind, code, plugin } = gap;
		if (plugin === undefined) {
			for (const a of tree.artifacts) {
				if (
					(kind === 'canceled' && a.state === 'canceled' && a.canceled_by === code) ||
					(kind === 'artifact_dropped' && a.state === 'dropped' && a.drop_reason === code)
				)
					out.add(a.id);
			}
			continue;
		}
		for (const j of tree.jobs) {
			if (j.analyzer !== plugin) continue;
			if (
				(kind === 'job_failed' && j.state === 'failed' && j.error_code === code) ||
				(kind === 'job_skipped' && j.state === 'skipped' && j.skip_reason === code) ||
				(kind === 'canceled' && j.state === 'canceled' && j.canceled_by === code)
			)
				out.add(j.artifact_id);
		}
	}
	return out;
}

/**
 * Whether the results shown for several runs together are incomplete: a run
 * they come from (`from`) is, or no run is complete.
 */
export function combinedIncomplete(
	runs: Pick<TaskSummary, 'id' | 'partial'>[],
	from: ReadonlySet<number>
): boolean {
	if (runs.length === 0) return false;
	return runs.every((r) => r.partial) || runs.some((r) => r.partial && from.has(r.id));
}
