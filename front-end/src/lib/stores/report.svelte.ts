import type {
	Classification,
	PluginReportView,
	SampleInfo,
	TaskReport,
	TaskSummary
} from '#lib/api/types.ts';

/**
 * One entry under the open view in the sidebar: a section of the page to
 * scroll to, or a link (such as one artifact of the Artifacts view).
 */
export interface ReportNavSub {
	id: string;
	label: string;
	meta?: string;
	/** `danger` for a failed section. */
	tone?: 'danger';
	/** Navigates instead of scrolling to `section-{id}`. */
	href?: string;
	/** Stroke icon path (24×24) drawn after the label, such as a file type. */
	icon?: string;
	/** Tint classes for the icon's tile. */
	iconTone?: string;
	/** Nesting depth under another entry, 0 for none. */
	depth?: number;
	/** Whether this is the first child of its parent (draws the connector from it). */
	firstChild?: boolean;
	/** Highlighted for links; sections are highlighted by scroll position. */
	current?: boolean;
	dimmed?: boolean;
	/**
	 * Id of the entry this one is listed under, such as a topic: it shows only
	 * while that entry, or another entry under it, is the section in view.
	 */
	group?: string;
}

/** One view of the report (a page tab), as the sidebar lists it. */
export interface ReportNavView {
	id: string;
	label: string;
	/** Stroke icon path (24×24). */
	icon: string;
	count?: string;
	href: string;
	active: boolean;
	subs: ReportNavSub[];
}

/** What the sidebar shows while a submission's report is open. */
export interface SamplePageState {
	sha256: string;
	sample: SampleInfo;
	tasks: TaskSummary[];
	/** Successful plugin views of the run currently shown on the sample page. */
	plugins: PluginReportView[];
	/** File name of the sample, or a short hash when none is known. */
	name: string;
	/** Type and size line under the name. */
	fileLabel: string;
	/** Null when there is no verdict: never shown as 0. */
	score: number | null;
	classification: Classification;
	/** The run is still going and there is no verdict yet. */
	analyzing: boolean;
	views: ReportNavView[];
}

let current = $state<TaskReport | null>(null);
let sampleState = $state<SamplePageState | null>(null);

export const reportStore = {
	get current() {
		return current;
	},
	set(report: TaskReport | null) {
		current = report;
	},

	get samplePage() {
		return sampleState;
	},
	get activePlugins() {
		return sampleState?.plugins ?? [];
	},
	setSamplePage(state: SamplePageState | null) {
		sampleState = state;
	}
};
