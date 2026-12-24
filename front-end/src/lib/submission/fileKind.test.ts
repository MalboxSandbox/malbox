import { describe, expect, it } from 'vitest';
import { fileKind } from './fileKind.ts';

const bytes = (...b: number[]) => new Uint8Array(b);
const ZIP = bytes(0x50, 0x4b, 3, 4);

describe('fileKind', () => {
	it('goes by the content before the name', () => {
		expect(fileKind('invoice.pdf', bytes(0x4d, 0x5a, 0x90))?.label).toBe('Windows program');
		expect(fileKind('run.sh', bytes(0x7f, 0x45, 0x4c, 0x46))?.label).toBe('Linux program');
	});

	it('tells archives from documents and apps in the same container', () => {
		expect(fileKind('a.zip', ZIP)).toEqual({ label: 'Zip archive', archive: true });
		expect(fileKind('a.docm', ZIP)).toEqual({ label: 'Office document', archive: false });
		expect(fileKind('a.jar', ZIP)).toEqual({ label: 'Java archive', archive: false });
	});

	it('finds the tar magic past the header', () => {
		const head = new Uint8Array(264);
		head.set([0x75, 0x73, 0x74, 0x61, 0x72], 257);
		expect(fileKind('a', head)?.archive).toBe(true);
	});

	it('falls back to the extension, then to nothing', () => {
		expect(fileKind('drop.PS1', bytes(1))?.label).toBe('PowerShell script');
		expect(fileKind('data', new Uint8Array())).toBeNull();
	});
});
