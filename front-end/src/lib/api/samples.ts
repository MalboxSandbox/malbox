import { requestJson, type FetchLike } from './client';
import type { ReportOptions, SampleOverviewResponse, SampleReportResponse } from './types';

export async function getSampleOverview(
	fetchFn: FetchLike,
	sha256: string
): Promise<SampleOverviewResponse> {
	return requestJson<SampleOverviewResponse>(fetchFn, `/v1/samples/${encodeURIComponent(sha256)}`);
}

// The sample's latest report of each plugin. Plugin reports are summary
// envelopes unless `sections` embeds the full reports.
export async function getSampleReport(
	fetchFn: FetchLike,
	sha256: string,
	opts: ReportOptions = {}
): Promise<SampleReportResponse> {
	const qs = opts.sections ? '?include=sections' : '';
	return requestJson<SampleReportResponse>(
		fetchFn,
		`/v1/samples/${encodeURIComponent(sha256)}/report${qs}`
	);
}
