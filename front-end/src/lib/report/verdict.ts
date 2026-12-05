import type { Classification } from '#lib/api/types.ts';

/** A verdict a plugin can actually give; `unknown` or none means there is no verdict. */
export type RealVerdict = Exclude<Classification, 'unknown'>;

const REAL = new Set<string>(['clean', 'suspicious', 'malicious']);

/** Whether `classification` is a verdict. Only then does a score mean anything. */
export function hasVerdict(
	classification: string | null | undefined
): classification is RealVerdict {
	return classification != null && REAL.has(classification);
}

/**
 * What a sample's score slot shows: a score, a run still going, a run that
 * failed, or nothing to show. Never a 0 standing in for "no verdict".
 */
export type VerdictState = 'scored' | 'analyzing' | 'failed' | 'none';

export function verdictState(
	classification: string | null | undefined,
	score: number | null | undefined,
	run: { running: boolean; failed: boolean }
): VerdictState {
	if (hasVerdict(classification) && score != null) return 'scored';
	if (run.running) return 'analyzing';
	if (run.failed) return 'failed';
	return 'none';
}

/** The word next to the score slot. */
export function verdictStateLabel(state: VerdictState, classification?: string | null): string {
	switch (state) {
		case 'scored':
			return classification ? classification.charAt(0).toUpperCase() + classification.slice(1) : '';
		case 'analyzing':
			return 'Analyzing';
		case 'failed':
			return 'Analysis failed';
		case 'none':
			return 'No verdict';
	}
}
