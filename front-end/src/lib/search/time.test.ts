import { describe, it, expect } from 'vitest';
import { relativeTime, shortDate } from './time';

describe('time labels', () => {
	const now = new Date(2026, 11, 1, 12, 0, 0);

	it('counts minutes and hours within a day', () => {
		expect(relativeTime(new Date(2026, 11, 1, 11, 59, 40).toISOString(), now)).toBe('Just now');
		expect(relativeTime(new Date(2026, 11, 1, 11, 48).toISOString(), now)).toBe('12m ago');
		expect(relativeTime(new Date(2026, 11, 1, 7, 0).toISOString(), now)).toBe('5h ago');
	});

	it('falls back to a day label', () => {
		expect(relativeTime(new Date(2026, 10, 29, 9, 0).toISOString(), now)).toBe('29 Nov');
		expect(shortDate(new Date(2025, 0, 3).toISOString(), now)).toBe('3 Jan 2025');
		expect(shortDate('nope', now)).toBe('nope');
	});
});
