import { request, requestJson, type FetchLike } from './client';
import type {
	Identification,
	IdentifyDraft,
	IdentifyOrigin,
	IdentifySourceContent,
	IdentifySourceKind,
	IdentifySources,
	IdentifyStatus,
	IdentifyStock,
	IdentifyTypeEntry,
	IdentifyUserConfig
} from './types';

const json = { 'content-type': 'application/json' };

function ifMatch(etag: string | null): Record<string, string> {
	return etag === null ? {} : { 'if-match': `"${etag}"` };
}

function sourcePath(kind: IdentifySourceKind, name: string): string {
	return `/v1/identify/${kind}/${encodeURIComponent(name)}`;
}

export async function getIdentifyStatus(fetchFn: FetchLike): Promise<IdentifyStatus> {
	return requestJson<IdentifyStatus>(fetchFn, '/v1/identify');
}

export async function listIdentifySources(fetchFn: FetchLike): Promise<IdentifySources> {
	return requestJson<IdentifySources>(fetchFn, '/v1/identify/sources');
}

export async function getIdentifyStock(fetchFn: FetchLike): Promise<IdentifyStock> {
	return requestJson<IdentifyStock>(fetchFn, '/v1/identify/stock');
}

export async function listIdentifyTypes(fetchFn: FetchLike): Promise<IdentifyTypeEntry[]> {
	return requestJson<IdentifyTypeEntry[]>(fetchFn, '/v1/identify/types');
}

export async function getIdentifySource(
	fetchFn: FetchLike,
	kind: IdentifySourceKind,
	name: string,
	origin: IdentifyOrigin
): Promise<IdentifySourceContent> {
	return requestJson<IdentifySourceContent>(fetchFn, `${sourcePath(kind, name)}?origin=${origin}`);
}

/** Creates (`etag` null) or replaces (`etag` of the loaded file) a user source. */
export async function putIdentifySource(
	fetchFn: FetchLike,
	kind: IdentifySourceKind,
	name: string,
	content: string,
	etag: string | null
): Promise<{ name: string; etag: string; generation: number }> {
	return requestJson(fetchFn, sourcePath(kind, name), {
		method: 'PUT',
		headers: { ...json, ...ifMatch(etag) },
		body: JSON.stringify({ content })
	});
}

export async function deleteIdentifySource(
	fetchFn: FetchLike,
	kind: IdentifySourceKind,
	name: string,
	etag: string
): Promise<{ generation: number }> {
	return requestJson(fetchFn, sourcePath(kind, name), {
		method: 'DELETE',
		headers: ifMatch(etag)
	});
}

export async function getIdentifyConfig(
	fetchFn: FetchLike
): Promise<{ config: IdentifyUserConfig; etag: string | null }> {
	return requestJson(fetchFn, '/v1/identify/config');
}

export async function putIdentifyConfig(
	fetchFn: FetchLike,
	config: IdentifyUserConfig,
	etag: string | null
): Promise<{ etag: string; generation: number }> {
	return requestJson(fetchFn, '/v1/identify/config', {
		method: 'PUT',
		headers: { ...json, ...ifMatch(etag) },
		body: JSON.stringify({ config })
	});
}

/** Resolves when the sources on disk plus `draft` compile; 422 lists the problems by source. */
export async function validateIdentifyDraft(
	fetchFn: FetchLike,
	draft: IdentifyDraft
): Promise<void> {
	await request(fetchFn, '/v1/identify/validate', {
		method: 'POST',
		headers: json,
		body: JSON.stringify(draft)
	});
}

export interface TestIdentifyRequest {
	file?: File;
	sha256?: string;
	name?: string;
	draft?: IdentifyDraft;
}

export async function testIdentify(
	fetchFn: FetchLike,
	req: TestIdentifyRequest
): Promise<{ saved: Identification; draft: Identification | null }> {
	const form = new FormData();
	if (req.file !== undefined) form.append('file', req.file, req.file.name);
	if (req.sha256 !== undefined) form.append('sha256', req.sha256);
	if (req.name !== undefined) form.append('name', req.name);
	if (req.draft !== undefined) form.append('draft', JSON.stringify(req.draft));
	return requestJson(fetchFn, '/v1/identify/test', { method: 'POST', body: form });
}
