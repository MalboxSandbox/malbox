import { describe, it, expect } from 'vitest';
import { validateWasmWrapper } from '../../loader/wasm';

describe('validateWasmWrapper', () => {
	it('accepts valid wrapper with apply', () => {
		const result = validateWasmWrapper({
			id: 'test',
			name: 'Test',
			category: 'compression',
			apply: async () => new Uint8Array()
		});
		expect(result.valid).toBe(true);
	});

	it('accepts wrapper with optional init', () => {
		const result = validateWasmWrapper({
			id: 'test',
			name: 'Test',
			category: 'compression',
			init: async () => {},
			apply: async () => new Uint8Array()
		});
		expect(result.valid).toBe(true);
	});

	it('rejects wrapper without apply', () => {
		const result = validateWasmWrapper({
			id: 'test',
			name: 'Test',
			category: 'compression'
		});
		expect(result.valid).toBe(false);
	});
});
