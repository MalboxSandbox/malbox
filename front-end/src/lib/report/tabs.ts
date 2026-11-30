/** The views of a submission's report, shown as page tabs and in the sidebar. */
export const REPORT_TABS = [
	{ id: 'overview', label: 'Overview', short: 'Overview' },
	{ id: 'static', label: 'Static analysis', short: 'Static' },
	{ id: 'dynamic', label: 'Dynamic analysis', short: 'Dynamic' },
	{ id: 'artifacts', label: 'Artifacts', short: 'Artifacts' },
	{ id: 'indicators', label: 'Indicators', short: 'Indicators' },
	{ id: 'details', label: 'Details', short: 'Details' }
] as const;

export type ReportTab = (typeof REPORT_TABS)[number]['id'];

const IDS = new Set<string>(REPORT_TABS.map((t) => t.id));

/** The tab named by `?tab=`, else the Overview. */
export function parseTab(value: string | null): ReportTab {
	return value && IDS.has(value) ? (value as ReportTab) : 'overview';
}

/** Stroke icons (24×24) for each view, drawn in the sidebar's tiles. */
export const TAB_ICONS: Record<ReportTab, string> = {
	overview: 'M3 3h7v9H3zM14 3h7v5h-7zM14 12h7v9h-7zM3 16h7v5H3z',
	static:
		'M14 2v4a2 2 0 0 0 2 2h4M4.268 21a2 2 0 0 0 1.727 1H18a2 2 0 0 0 2-2V7l-5-5H6a2 2 0 0 0-2 2v3M9 18l-1.5-1.5M5 17a3 3 0 1 0 0-6 3 3 0 0 0 0 6z',
	dynamic:
		'M22 12h-2.48a2 2 0 0 0-1.93 1.46l-2.35 8.36a.25.25 0 0 1-.48 0L9.24 2.18a.25.25 0 0 0-.48 0l-2.35 8.36A2 2 0 0 1 4.49 12H2',
	artifacts:
		'M20 7h-3a2 2 0 0 1-2-2V2M9 18a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h7l4 4v10a2 2 0 0 1-2 2ZM3 7.6v12.8A1.6 1.6 0 0 0 4.6 22h9.8',
	indicators: 'M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zM22 12h-4M6 12H2M12 6V2M12 22v-4',
	details: 'M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zM12 16v-4M12 8h.01'
};
