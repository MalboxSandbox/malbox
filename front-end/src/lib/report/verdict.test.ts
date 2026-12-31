import { describe, expect, it } from 'vitest';
import { hasVerdict, verdictLabel, verdictState, verdictStateLabel } from './verdict.ts';

const idle = { running: false, failed: false };

describe('hasVerdict', () => {
	it('accepts the three real verdicts only', () => {
		expect(hasVerdict('clean')).toBe(true);
		expect(hasVerdict('suspicious')).toBe(true);
		expect(hasVerdict('malicious')).toBe(true);
		expect(hasVerdict('unknown')).toBe(false);
		expect(hasVerdict(null)).toBe(false);
		expect(hasVerdict(undefined)).toBe(false);
	});
});

describe('verdictState', () => {
	it('is scored only with a real verdict and a score', () => {
		expect(verdictState('malicious', 87, idle)).toBe('scored');
		expect(verdictState('clean', 0, idle)).toBe('scored');
	});

	it('never treats a missing verdict as a score of 0', () => {
		expect(verdictState('unknown', 0, idle)).toBe('none');
		expect(verdictState(undefined, undefined, idle)).toBe('none');
		expect(verdictState('malicious', null, idle)).toBe('none');
	});

	it('tells a running or failed run apart from no verdict', () => {
		expect(verdictState(undefined, undefined, { running: true, failed: false })).toBe('analyzing');
		expect(verdictState('unknown', 0, { running: false, failed: true })).toBe('failed');
	});

	it('keeps a real score while a rescan runs', () => {
		expect(verdictState('suspicious', 61, { running: true, failed: false })).toBe('scored');
	});
});

describe('verdictStateLabel', () => {
	it('names each state', () => {
		expect(verdictStateLabel('scored', 'malicious')).toBe('Malicious');
		expect(verdictStateLabel('analyzing')).toBe('Analyzing');
		expect(verdictStateLabel('failed')).toBe('Analysis failed');
		expect(verdictStateLabel('none')).toBe('No verdict');
	});
});

describe('verdictLabel', () => {
	const qualified = 'No detection (incomplete analysis)';

	it('qualifies a verdict without a detection when analysis is missing', () => {
		for (const c of ['clean', 'unknown', null, undefined]) {
			expect(verdictLabel(c, true)).toBe(qualified);
		}
		expect(verdictStateLabel('scored', 'clean', true)).toBe(qualified);
		expect(verdictStateLabel('none', 'unknown', true)).toBe(qualified);
	});

	it('never weakens a detection', () => {
		expect(verdictLabel('malicious', true)).toBe('Malicious');
		expect(verdictStateLabel('scored', 'suspicious', true)).toBe('Suspicious');
		// A detection without a score is not "no detection".
		expect(verdictStateLabel('none', 'malicious', true)).not.toBe(qualified);
	});

	it('leaves a run that is still going or failed as it is', () => {
		expect(verdictStateLabel('analyzing', 'unknown', true)).toBe('Analyzing');
		expect(verdictStateLabel('failed', 'unknown', true)).toBe('Analysis failed');
	});
});
