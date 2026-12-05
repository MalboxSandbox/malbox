/** The built-in views of a submission's report, shown as page tabs and in the sidebar. */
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

/**
 * The tab named by `?tab=`: a built-in tab or one of `extra` (the views
 * plugins added), else the Overview.
 */
export function parseTab(value: string | null, extra: ReadonlySet<string> = new Set()): string {
	return value && (IDS.has(value) || extra.has(value)) ? value : 'overview';
}

/** Whether `tab` lists plugin sections in groups: a stage, or a view a plugin added. */
export function isSectionTab(tab: string): boolean {
	return tab === 'static' || tab === 'dynamic' || tab.startsWith('p:');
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

/** The icon a plugin's view gets when it names none or an unknown one. */
const DEFAULT_VIEW_ICON = 'm12 2 10 5-10 5L2 7zM2 17l10 5 10-5M2 12l10 5 10-5';

/**
 * Icons a plugin can name for a view it adds (`ReportView.icon`), as stroke
 * paths (24×24). Documented in docs/reference/plugin-sdk/results.mdx.
 */
const VIEW_ICONS: Record<string, string> = {
	overview: TAB_ICONS.overview,
	file: TAB_ICONS.static,
	activity: TAB_ICONS.dynamic,
	files: TAB_ICONS.artifacts,
	target: TAB_ICONS.indicators,
	info: TAB_ICONS.details,
	layers: DEFAULT_VIEW_ICON,
	list: 'M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01',
	code: 'm16 18 6-6-6-6M8 6l-6 6 6 6',
	globe:
		'M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zM2 12h20M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z',
	shield:
		'M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z'
};

/** The stroke icon for a plugin's view named `name`. */
export function viewIcon(name: string | null): string {
	return name && Object.hasOwn(VIEW_ICONS, name) ? VIEW_ICONS[name] : DEFAULT_VIEW_ICON;
}
