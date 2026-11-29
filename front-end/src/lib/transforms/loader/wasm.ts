interface ValidationResult {
	valid: boolean;
	errors: string[];
}

export function validateWasmWrapper(obj: unknown): ValidationResult {
	const errors: string[] = [];
	if (!obj || typeof obj !== 'object') {
		return { valid: false, errors: ['Wrapper must be an object'] };
	}
	const w = obj as Record<string, unknown>;
	if (!w.id) errors.push('Wrapper must export an id');
	if (!w.name) errors.push('Wrapper must export a name');
	if (!w.category) errors.push('Wrapper must export a category');
	if (typeof w.apply !== 'function') errors.push('Wrapper must export an apply function');
	return { valid: errors.length === 0, errors };
}
