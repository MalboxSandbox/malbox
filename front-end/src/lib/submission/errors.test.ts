import { describe, expect, it } from 'vitest';
import { ApiError } from '#lib/api/errors.ts';
import { submissionError } from './errors.ts';

describe('submissionError', () => {
	it('names each refused option', () => {
		const err = new ApiError(422, 'validation', 'Unprocessable', null, {
			'params.deadline_secs': ['must be at most 600'],
			machine_id: ['unknown machine']
		});
		expect(submissionError(err, 'x')).toBe(
			'deadline_secs: must be at most 600; machine_id: unknown machine'
		);
	});

	it('falls back to the server message, then to the given text', () => {
		expect(submissionError(new ApiError(500, 'server', 'Boom', null), 'x')).toBe('Boom');
		expect(submissionError(new Error('odd'), 'Upload failed.')).toBe('Upload failed.');
	});
});
