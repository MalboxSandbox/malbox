import { describe, it, expect } from 'vitest';
import { validateJsModule } from '../../loader/js';

describe('validateJsModule', () => {
	it('accepts valid module with apply', () => {
		const result = validateJsModule({
			id: 'test',
			name: 'Test',
			category: 'custom',
			apply: () => new Uint8Array()
		});
		expect(result.valid).toBe(true);
	});

	it('rejects module without apply', () => {
		const result = validateJsModule({
			id: 'test',
			name: 'Test',
			category: 'custom'
		});
		expect(result.valid).toBe(false);
		expect(result.errors).toContain('Module must export an apply function');
	});

	it('rejects module without id', () => {
		const result = validateJsModule({
			name: 'Test',
			category: 'custom',
			apply: () => new Uint8Array()
		});
		expect(result.valid).toBe(false);
	});
});
