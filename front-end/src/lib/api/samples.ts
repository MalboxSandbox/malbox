import { requestJson, type FetchLike } from './client';
import type {
	ReportOptions,
	SampleOverviewResponse,
	SampleReportResponse,
	SinglePluginReport
} from './types';

export async function getSampleOverview(
	fetchFn: FetchLike,
	sha256: string
): Promise<SampleOverviewResponse> {
	return requestJson<SampleOverviewResponse>(fetchFn, `/v1/samples/${encodeURIComponent(sha256)}`);
}

// The sample's latest report of each plugin. Plugin reports are summary
// envelopes unless `include` embeds the full reports or their outlines.
export async function getSampleReport(
	fetchFn: FetchLike,
	sha256: string,
	opts: ReportOptions = {}
): Promise<SampleReportResponse> {
	const qs = opts.include ? `?include=${opts.include}` : '';
	return requestJson<SampleReportResponse>(
		fetchFn,
		`/v1/samples/${encodeURIComponent(sha256)}/report${qs}`
	);
}

// The sample's latest full report of one plugin; `sections` keeps only the
// top-level sections with those ids.
export async function getSamplePluginReport(
	fetchFn: FetchLike,
	sha256: string,
	pluginName: string,
	opts: { sections?: string[] } = {}
): Promise<SinglePluginReport> {
	const qs = opts.sections ? `?sections=${encodeURIComponent(opts.sections.join(','))}` : '';
	return requestJson<SinglePluginReport>(
		fetchFn,
		`/v1/samples/${encodeURIComponent(sha256)}/report/plugins/${encodeURIComponent(pluginName)}${qs}`
	);
}
