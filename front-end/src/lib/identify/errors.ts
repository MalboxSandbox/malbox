import { isApiError } from '#lib/api/errors.ts';
import { toasts } from '#lib/stores/toasts.svelte.ts';

/**
 * Reports a failed identification request: returns the per-source errors of
 * a 422 for display, otherwise shows a toast ("Changed on disk — reload" for
 * a 412) and returns null.
 */
export function identifyFailure(err: unknown, fallback: string): Record<string, string[]> | null {
	if (isApiError(err) && err.kind === 'validation' && err.fieldErrors) return err.fieldErrors;
	if (isApiError(err) && err.status === 412) {
		toasts.push({ kind: 'error', message: 'Changed on disk — reload' });
	} else {
		toasts.push({ kind: 'error', message: isApiError(err) ? err.message : fallback });
	}
	return null;
}
