import { describe, expect, it } from 'vitest';
import {
	CANCEL_LABEL,
	DROP_LABEL,
	ERROR_LABEL,
	GAP_LABEL,
	SKIP_LABEL,
	STOP_LABEL,
	cancelLabel,
	detonationNotice,
	errorLabel,
	gapLabel,
	jobNote
} from './outcomes.ts';
import type { DetonationEnd, JobOutcome, TaskGap } from '#lib/api/types.ts';

const outcome = (extra: Partial<JobOutcome> = {}): JobOutcome => ({
	error_code: null,
	skip_reason: null,
	canceled_by: null,
	error_message: null,
	gaps: [],
	detonation_end: null,
	...extra
});

describe('labels', () => {
	it('tell the codes of one vocabulary apart', () => {
		for (const table of [
			ERROR_LABEL,
			SKIP_LABEL,
			CANCEL_LABEL,
			DROP_LABEL,
			GAP_LABEL,
			STOP_LABEL
		]) {
			const words = Object.values(table);
			expect(new Set(words).size).toBe(words.length);
		}
	});

	it('show a code from a newer server as sent', () => {
		expect(errorLabel('quota_exceeded' as never)).toBe('quota_exceeded');
		expect(cancelLabel('toString' as never)).toBe('toString');
		expect(gapLabel({ kind: 'gap', code: 'new_gap' } as unknown as TaskGap)).toBe('new_gap');
		expect(gapLabel({ kind: 'new_kind', code: 'why' } as unknown as TaskGap)).toBe('why');
	});

	it('read a gap in the vocabulary its kind names', () => {
		expect(gapLabel({ kind: 'job_skipped', code: 'detonation_budget' })).toBe(
			'Detonation limit reached'
		);
		expect(gapLabel({ kind: 'canceled', code: 'task_deadline' })).toBe('Run deadline reached');
		expect(gapLabel({ kind: 'artifact_dropped', code: 'max_depth' })).toBe('Nested too deep');
	});
});

describe('jobNote', () => {
	it('gives the reason and the message of a job that did not finish', () => {
		expect(
			jobNote({
				state: 'failed',
				...outcome({ error_code: 'machine_lost', error_message: 'agent gone' })
			})
		).toBe('Machine stopped working: agent gone');
		expect(jobNote({ state: 'skipped', ...outcome({ skip_reason: 'not_enough_time' }) })).toBe(
			'Not enough time left'
		);
		expect(jobNote({ state: 'canceled', ...outcome({ canceled_by: 'user' }) })).toBe(
			'Canceled by a user'
		);
	});

	it('names what a finished job is missing, each reason once', () => {
		const gap = { plugin: 'capa', message: 'x' };
		const gaps = [
			{ ...gap, code: 'time_limit' as const },
			{ ...gap, code: 'time_limit' as const },
			{ ...gap, code: 'events_lost' as const }
		];
		expect(jobNote({ state: 'completed', ...outcome({ gaps }) })).toBe(
			'Incomplete: Time limit reached, Events lost'
		);
		expect(jobNote({ state: 'completed', ...outcome() })).toBeNull();
	});
});

describe('detonationNotice', () => {
	const end = (extra: Partial<DetonationEnd>): DetonationEnd => ({
		reason: 'timeout',
		observed_secs: 300,
		window_secs: 300,
		sample_running: null,
		...extra
	});

	it('says when the sample outlived the window', () => {
		expect(detonationNotice(end({ sample_running: true }))).toBe(
			'Observation ended after 300 s: time limit reached. The sample was still running, so later behaviour was not observed.'
		);
	});

	it('claims nothing about a sample that ended or is not known to run', () => {
		for (const sample_running of [false, null]) {
			expect(detonationNotice(end({ sample_running }))).toBe(
				'Observation ended after 300 s: time limit reached.'
			);
		}
	});

	it('says when the sample exited, and when it never started', () => {
		expect(
			detonationNotice(end({ reason: 'sample_exited', observed_secs: 12, sample_running: false }))
		).toBe('Ended after 12 s: every process of the sample had exited.');
		expect(detonationNotice(end({ reason: 'launch_failed', observed_secs: 0 }))).toBe(
			'The sample could not be started, so nothing was observed.'
		);
	});

	it('shows a reason from a newer server as sent', () => {
		expect(detonationNotice(end({ reason: 'disk_full' as never, observed_secs: 5 }))).toBe(
			'Observation ended after 5 s: disk_full.'
		);
	});
});
