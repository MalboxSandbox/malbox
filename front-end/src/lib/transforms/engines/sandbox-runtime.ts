import { validateJsModule } from '../loader/js';
import { validateWasmWrapper } from '../loader/wasm';

/** Kind of custom transform source executed inside the sandbox worker. */
export type SandboxKind = 'js' | 'wasm';

type Params = Record<string, string | number | boolean>;

/** Message posted from the main thread to the sandbox worker. */
export interface SandboxRequest {
	id: number;
	kind: SandboxKind;
	source: string;
	input: ArrayBuffer;
	params: Params;
}

/** Message posted back from the sandbox worker to the main thread. */
export interface SandboxResponse {
	id: number;
	output?: ArrayBuffer;
	error?: string;
}

interface SandboxModule {
	init?: () => Promise<void> | void;
	apply: (input: Uint8Array, params: Params) => Promise<unknown> | unknown;
}

// Evaluated modules, keyed by kind and source, so a WASM wrapper is
// instantiated (and its `init` run) once per worker rather than per call.
const modules = new Map<string, Promise<SandboxModule>>();

async function instantiate(kind: SandboxKind, source: string): Promise<SandboxModule> {
	const mod: unknown = new Function(`return (${source});`)();
	const validation = kind === 'wasm' ? validateWasmWrapper(mod) : validateJsModule(mod);
	if (!validation.valid) {
		const label = kind === 'wasm' ? 'WASM wrapper' : 'JS transform';
		throw new Error(`Invalid ${label}: ${validation.errors.join(', ')}`);
	}
	const m = mod as SandboxModule;
	if (m.init) await m.init();
	return m;
}

function loadModule(kind: SandboxKind, source: string): Promise<SandboxModule> {
	const key = `${kind}\0${source}`;
	let mod = modules.get(key);
	if (!mod) {
		mod = instantiate(kind, source);
		modules.set(key, mod);
		mod.catch(() => modules.delete(key));
	}
	return mod;
}

/**
 * Evaluates a custom transform source (once per kind and source) and applies it
 * to `input`. Meant to run inside the sandbox worker, never on the main thread.
 */
export async function executeSandboxed(
	kind: SandboxKind,
	source: string,
	input: Uint8Array,
	params: Params
): Promise<Uint8Array> {
	const mod = await loadModule(kind, source);
	const result = await mod.apply(input, params);
	if (result instanceof Uint8Array) return result;
	if (result instanceof ArrayBuffer) return new Uint8Array(result);
	throw new Error('apply must return a Uint8Array or ArrayBuffer');
}
