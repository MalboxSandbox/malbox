import type { FetchLike } from '#lib/api/client.ts';
import { getSampleOverview } from '#lib/api/samples.ts';
import { lookupSample } from '#lib/api/tasks.ts';
import { combinedIncomplete } from '#lib/report/gaps.ts';
import { KIND_HEAD_BYTES, fileKind, type FileKind } from './fileKind.ts';

/** A chosen file that has been analysed before. */
export interface KnownSample {
	id: number;
	sha256: string;
	runs: number;
	verdict: string | null;
	/** Every run is missing some of its analysis. */
	incomplete: boolean;
	/** Creation time of the latest run. */
	lastRun: string | null;
}

export async function readKind(file: File): Promise<FileKind | null> {
	const head = await file.slice(0, KIND_HEAD_BYTES).arrayBuffer();
	return fileKind(file.name, new Uint8Array(head));
}

async function sha256(file: File): Promise<string> {
	const hash = await crypto.subtle.digest('SHA-256', await file.arrayBuffer());
	return Array.from(new Uint8Array(hash))
		.map((b) => b.toString(16).padStart(2, '0'))
		.join('');
}

/** The earlier analyses of a file; null when there are none, or they cannot be looked up. */
export async function findKnown(fetchFn: FetchLike, file: File): Promise<KnownSample | null> {
	try {
		const { sample, task_ids } = await lookupSample(fetchFn, 'sha256', await sha256(file));
		if (task_ids.length === 0) return null;
		const known = { id: sample.id, sha256: sample.sha256, runs: task_ids.length };
		const overview = await getSampleOverview(fetchFn, sample.sha256).catch(() => null);
		const dates = (overview?.tasks ?? []).map((t) => t.created_on).sort();
		return {
			...known,
			verdict: overview?.aggregate.worst_verdict ?? null,
			incomplete: combinedIncomplete(overview?.tasks ?? [], new Set()),
			lastRun: dates.at(-1) ?? null
		};
	} catch {
		return null;
	}
}
