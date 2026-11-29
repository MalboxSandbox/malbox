import type { TaskReport, TaskSummary, SampleInfo, PluginReportView } from '#lib/api/types.ts';

let current = $state<TaskReport | null>(null);

let sampleState = $state<{
	sha256: string;
	sample: SampleInfo;
	tasks: TaskSummary[];
	/** Successful plugin views of the run currently shown on the sample page. */
	plugins: PluginReportView[];
} | null>(null);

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
	setSamplePage(state: typeof sampleState) {
		sampleState = state;
	}
};
