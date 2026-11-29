interface ValidationResult {
	valid: boolean;
	errors: string[];
}

export function validateJsModule(obj: unknown): ValidationResult {
	const errors: string[] = [];
	if (!obj || typeof obj !== 'object') {
		return { valid: false, errors: ['Module must be an object'] };
	}
	const m = obj as Record<string, unknown>;
	if (!m.id) errors.push('Module must export an id');
	if (!m.name) errors.push('Module must export a name');
	if (!m.category) errors.push('Module must export a category');
	if (typeof m.apply !== 'function') errors.push('Module must export an apply function');
	return { valid: errors.length === 0, errors };
}
