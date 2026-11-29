import { describe, it, expect } from 'vitest';
import { executeSandboxed } from '../engines/sandbox-runtime';

const reverser = `{
	id: 'reverser',
	name: 'Reverser',
	category: 'custom',
	apply(input) { return new Uint8Array([...input].reverse()); }
}`;

describe('executeSandboxed', () => {
	it('evaluates and applies a JS transform', async () => {
		const out = await executeSandboxed('js', reverser, new Uint8Array([1, 2, 3]), {});
		expect(out).toEqual(new Uint8Array([3, 2, 1]));
	});

	it('runs a WASM wrapper init once across calls', async () => {
		const source = `{
			id: 'counter',
			name: 'Counter',
			category: 'custom',
			inits: 0,
			async init() { this.inits++; },
			async apply() { return new Uint8Array([this.inits]); }
		}`;
		await executeSandboxed('wasm', source, new Uint8Array(), {});
		const out = await executeSandboxed('wasm', source, new Uint8Array(), {});
		expect(out).toEqual(new Uint8Array([1]));
	});

	it('passes params and accepts ArrayBuffer results', async () => {
		const source = `{
			id: 'param',
			name: 'Param',
			category: 'custom',
			apply(input, params) { return new Uint8Array([params.n]).buffer; }
		}`;
		const out = await executeSandboxed('js', source, new Uint8Array(), { n: 7 });
		expect(out).toEqual(new Uint8Array([7]));
	});

	it('rejects invalid modules', async () => {
		await expect(executeSandboxed('wasm', `{ name: 'bad' }`, new Uint8Array(), {})).rejects.toThrow(
			/Invalid WASM wrapper/
		);
	});

	it('rejects non-byte results', async () => {
		const source = `{ id: 'x', name: 'X', category: 'custom', apply() { return 'nope'; } }`;
		await expect(executeSandboxed('js', source, new Uint8Array(), {})).rejects.toThrow(
			/must return/
		);
	});
});
