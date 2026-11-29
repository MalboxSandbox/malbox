import { describe, it, expect } from 'vitest';
import { decodeWorkbenchData, workbenchHref } from './workbench';

describe('workbenchHref', () => {
	it('round-trips a UTF-8 value through ?data=', () => {
		const url = new URL(workbenchHref('héllo+/= wörld'), 'http://x');
		const bytes = decodeWorkbenchData(url.searchParams.get('data')!);
		expect(new TextDecoder().decode(bytes)).toBe('héllo+/= wörld');
		expect(url.searchParams.has('steps')).toBe(false);
	});

	it('includes steps as JSON', () => {
		const steps = [
			{ transformId: 'base64-decode', params: { a: '50%' }, source: 'manual' as const }
		];
		const url = new URL(workbenchHref('x', steps), 'http://x');
		expect(JSON.parse(url.searchParams.get('steps')!)).toEqual(steps);
	});
});
