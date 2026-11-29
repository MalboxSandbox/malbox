import type { PipelineStep } from '#lib/transforms/index.ts';

/**
 * Builds a `/workbench` link that preloads `value` as input (`?data=`, base64 of
 * the bytes; strings are UTF-8 encoded) and, optionally, a pipeline (`?steps=`).
 */
export function workbenchHref(value: string | Uint8Array, steps?: PipelineStep[]): string {
	const bytes = typeof value === 'string' ? new TextEncoder().encode(value) : value;
	let binary = '';
	for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
	const params = new URLSearchParams({ data: btoa(binary) });
	if (steps && steps.length > 0) params.set('steps', JSON.stringify(steps));
	return `/workbench?${params}`;
}

/** Decodes a workbench `?data=` value produced by {@link workbenchHref}. */
export function decodeWorkbenchData(data: string): Uint8Array {
	const binary = atob(data);
	const bytes = new Uint8Array(binary.length);
	for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
	return bytes;
}
