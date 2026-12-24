import { isApiError } from '#lib/api/errors.ts';

/** What to tell the user about a refused submission, naming the options at fault. */
export function submissionError(err: unknown, fallback: string): string {
	if (!isApiError(err)) return fallback;
	const fields = Object.entries(err.fieldErrors ?? {});
	if (fields.length === 0) return err.message;
	return fields
		.map(([field, messages]) => `${field.replace(/^params\./, '')}: ${messages.join(', ')}`)
		.join('; ');
}
