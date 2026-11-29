import { executeSandboxed, type SandboxRequest, type SandboxResponse } from './sandbox-runtime';

self.onmessage = async (e: MessageEvent<SandboxRequest>) => {
	const { id, kind, source, input, params } = e.data;
	try {
		const result = await executeSandboxed(kind, source, new Uint8Array(input), params);
		const output = result.buffer.slice(
			result.byteOffset,
			result.byteOffset + result.byteLength
		) as ArrayBuffer;
		const msg: SandboxResponse = { id, output };
		self.postMessage(msg, { transfer: [output] });
	} catch (err) {
		const msg: SandboxResponse = {
			id,
			error: err instanceof Error ? err.message : String(err)
		};
		self.postMessage(msg);
	}
};
