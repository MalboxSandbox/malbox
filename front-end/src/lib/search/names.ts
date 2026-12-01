import { search } from '#lib/api/search.ts';
import type { FetchLike } from '#lib/api/client.ts';
import type { TaskHit } from '#lib/api/types.ts';
import { clause } from './query';

/** The file name part of a task target (a path or a bare name). */
export function displayName(target: string): string {
	const i = Math.max(target.lastIndexOf('/'), target.lastIndexOf('\\'));
	return i >= 0 && i < target.length - 1 ? target.slice(i + 1) : target;
}

/**
 * The name each sample was last submitted as, from the tasks index. Sample
 * hits carry no name, so one batched query fills them in; failures leave the
 * map empty and callers fall back to the hash.
 */
export async function sampleNames(
	fetchFn: FetchLike,
	sha256s: string[]
): Promise<Map<string, string>> {
	const names = new Map<string, string>();
	const unique = [...new Set(sha256s)].slice(0, 50);
	if (unique.length === 0) return names;
	try {
		const page = await search<TaskHit>(fetchFn, 'tasks', {
			q: unique.map((s) => clause('sha256', s)).join(' OR '),
			limit: 100
		});
		for (const t of page.items) {
			if (t.sha256 && !names.has(t.sha256)) names.set(t.sha256, displayName(t.target));
		}
	} catch {
		// Names are decoration; the hash still identifies the sample.
	}
	return names;
}

/** `7d3f9a2c…bb8e2f1` */
export function shortHash(h: string): string {
	return h.length > 16 ? `${h.slice(0, 8)}…${h.slice(-6)}` : h;
}
