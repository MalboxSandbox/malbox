import { requestJson, type FetchLike } from './client';
import type { SampleOverviewResponse, SampleReportResponse, SinglePluginReport } from './types';

export async function getSampleOverview(
	fetchFn: FetchLike,
	sha256: string
): Promise<SampleOverviewResponse> {
	return requestJson<SampleOverviewResponse>(fetchFn, `/v1/samples/${encodeURIComponent(sha256)}`);
}

export async function getSampleReport(
	fetchFn: FetchLike,
	sha256: string
): Promise<SampleReportResponse> {
	return requestJson<SampleReportResponse>(
		fetchFn,
		`/v1/samples/${encodeURIComponent(sha256)}/report`
	);
}

// Full report (with sections) of the sample's latest run of one plugin.
export async function getSamplePluginReport(
	fetchFn: FetchLike,
	sha256: string,
	pluginName: string
): Promise<SinglePluginReport> {
	return requestJson<SinglePluginReport>(
		fetchFn,
		`/v1/samples/${encodeURIComponent(sha256)}/report/plugins/${encodeURIComponent(pluginName)}`
	);
}
