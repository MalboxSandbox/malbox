import { describe, it, expect } from 'vitest';
import { valueLabel } from './tabs';

describe('valueLabel', () => {
	it('capitalizes verdicts', () => {
		expect(valueLabel('verdict', 'malicious')).toBe('Malicious');
	});

	it('names a missing verdict instead of showing "Unknown"', () => {
		expect(valueLabel('verdict', 'unknown')).toBe('No verdict');
	});

	it('leaves other fields as they are', () => {
		expect(valueLabel('label', 'packed')).toBe('packed');
	});
});
