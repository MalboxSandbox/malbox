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

/** Said instead of a verdict that found nothing when some of the analysis is missing. */
export const INCOMPLETE_VERDICT = 'No detection (incomplete analysis)';

/** Whether `classification` is a detection, which holds however much is missing. */
export function isDetection(classification: string | null | undefined): boolean {
	return classification === 'malicious' || classification === 'suspicious';
}

/**
 * A verdict in words. With `incomplete` results, anything but a detection
 * says so: what was missed may be in what is missing.
 */
export function verdictLabel(
	classification: string | null | undefined,
	incomplete = false
): string {
	if (incomplete && !isDetection(classification)) return INCOMPLETE_VERDICT;
	if (!hasVerdict(classification)) return 'No verdict';
	return classification.charAt(0).toUpperCase() + classification.slice(1);
}

/** The words next to the score slot. */
export function verdictStateLabel(
	state: VerdictState,
	classification?: string | null,
	incomplete = false
): string {
	switch (state) {
		case 'scored':
			return verdictLabel(classification, incomplete);
		case 'analyzing':
			return 'Analyzing';
		case 'failed':
			return 'Analysis failed';
		case 'none':
			return incomplete && !isDetection(classification) ? INCOMPLETE_VERDICT : 'No verdict';
	}
}
