import { describe, expect, it } from 'vitest';
import type { PluginOperationEvent } from '#lib/api/types.ts';
import {
	applyEvent,
	emptyView,
	failureLine,
	MAX_LOG_LINES,
	percentOf,
	statusLine
} from './operation.ts';

function view(...events: PluginOperationEvent[]) {
	const v = emptyView();
	for (const e of events) applyEvent(v, e);
	return v;
}
const start = (step: string): PluginOperationEvent => ({ type: 'step_started', step });

describe('applyEvent', () => {
	it('tracks steps and clears progress between them', () => {
		const v = view(
			start('Downloading asset'),
			{ type: 'download_progress', done: 1, total: 4, label: 'plugin archive' },
			{ type: 'step_completed', step: 'Downloading asset', detail: '4 B' },
			start('Extracting archive')
		);
		expect(v.steps).toEqual([
			{ name: 'Downloading asset', state: 'done', detail: '4 B' },
			{ name: 'Extracting archive', state: 'running', detail: '' }
		]);
		expect(v.progress).toBeNull();
	});

	it('keeps the last build output lines', () => {
		const v = emptyView();
		for (let i = 0; i <= MAX_LOG_LINES; i++) {
			applyEvent(v, { type: 'build_output', line: String(i) });
		}
		expect(v.log).toHaveLength(MAX_LOG_LINES);
		expect(v.log[0]).toBe('1');
	});

	it('ignores events after the end', () => {
		const end = { type: 'finished', status: 'succeeded', error: null, version: '1.0.0' } as const;
		const v = view(end, start('late'));
		expect(v.outcome).toEqual({ status: 'succeeded', error: null, version: '1.0.0' });
		expect(v.steps).toEqual([]);
	});
});

describe('status', () => {
	it('names the running step and how far it is', () => {
		const step = start('Building');
		expect(statusLine('update', emptyView())).toBe('Updating');
		expect(statusLine('install', view(step))).toBe('Building');
		const at = (done: number, total: number, label: string) =>
			view(step, { type: 'build_progress', done, total, label });
		expect(statusLine('install', at(212, 340, 'serde'))).toBe('Building, 212 of 340');
		expect(statusLine('install', at(12, 0, '12 crates'))).toBe('Building, 12 crates');
		expect(statusLine('install', at(45, 100, ''))).toBe('Building, 45%');
		expect(percentOf(at(12, 0, '12 crates').progress)).toBeNull();
		expect(percentOf(at(85, 340, '').progress)).toBe(25);
	});

	it('gives the reason of a failure', () => {
		const failed: PluginOperationEvent = { type: 'step_failed', step: 'Building', error: 'no uv' };
		const end = { type: 'finished', status: 'failed', version: null } as const;
		expect(failureLine('install', view(failed, { ...end, error: 'build failed' }))).toBe(
			'build failed'
		);
		expect(failureLine('install', view(failed, { ...end, error: null }))).toBe('no uv');
		expect(failureLine('remove', view({ ...end, error: null }))).toBe('Removal failed.');
	});
});
