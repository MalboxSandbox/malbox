import { describe, expect, it } from 'vitest';
import { defaultConfig, toSubmissionParams, type SubmissionConfig } from './config.ts';

function extractionConfig(): SubmissionConfig {
	return {
		...defaultConfig(),
		passwords: ['a'],
		pick: ['*.exe'],
		continueAfterExtract: true
	};
}

describe('toSubmissionParams', () => {
	it('sends passwords, picked members and the extractor override', () => {
		expect(toSubmissionParams(extractionConfig(), ['host-archive-extractor'])).toEqual({
			detonate: 'auto',
			detonate_children: 'extracted',
			max_detonations: 3,
			deep_scan: false,
			ignore_cache: false,
			initial_data: { passwords: ['a'] },
			detonation: { pick: ['*.exe'] },
			plugin_params: { 'host-archive-extractor': { continue_after_extract: true } }
		});
	});

	it('omits plugin parameters for an extractor that is not installed', () => {
		const params = toSubmissionParams(extractionConfig(), []);
		expect(params).not.toHaveProperty('plugin_params');
		expect(params.detonation).toEqual({ pick: ['*.exe'] });
	});

	it('sends detonate_alone and never-detonate only when set', () => {
		expect(
			toSubmissionParams({ ...defaultConfig(), vmMode: 'no-vm', detonateAlone: true }, [])
		).toMatchObject({ detonate: 'never', detonate_alone: true });
		expect(toSubmissionParams(defaultConfig(), [])).not.toHaveProperty('detonate_alone');
	});
});
