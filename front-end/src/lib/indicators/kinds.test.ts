import { describe, it, expect } from 'vitest';
import { INDICATOR_KINDS, kindCategory, kindLabel, migrateKindList } from './kinds';

describe('indicator kinds', () => {
	it('lists the 36 typed kinds', () => {
		expect(INDICATOR_KINDS).toHaveLength(36);
	});

	it('migrates legacy kind lists, deduplicating in order', () => {
		expect(migrateKindList(['ip', 'sha256', 'network.url', 'ip'])).toEqual([
			'network.ipv4',
			'network.ipv6',
			'hash.sha256',
			'network.url'
		]);
	});

	it('categorizes kinds', () => {
		expect(kindCategory('host.file_path')).toBe('filesystem');
		expect(kindCategory('custom.x')).toBe('other');
	});

	it('labels kinds', () => {
		expect(kindLabel('file.pe.imphash')).toBe('pe imphash');
		expect(kindLabel('custom.foo')).toBe('foo');
	});
});
