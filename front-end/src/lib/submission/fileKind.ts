export interface FileKind {
	label: string;
	archive: boolean;
}

/** Bytes `fileKind` needs from the start of a file. */
export const KIND_HEAD_BYTES = 264;

const MAGIC: { bytes: number[]; at?: number; label: string; archive?: boolean }[] = [
	{ bytes: [0x4d, 0x5a], label: 'Windows program' },
	{ bytes: [0x7f, 0x45, 0x4c, 0x46], label: 'Linux program' },
	{ bytes: [0xcf, 0xfa, 0xed, 0xfe], label: 'macOS program' },
	{ bytes: [0xce, 0xfa, 0xed, 0xfe], label: 'macOS program' },
	{ bytes: [0x25, 0x50, 0x44, 0x46], label: 'PDF document' },
	{ bytes: [0xd0, 0xcf, 0x11, 0xe0], label: 'Office document' },
	{ bytes: [0x7b, 0x5c, 0x72, 0x74, 0x66], label: 'RTF document' },
	{ bytes: [0x4c, 0, 0, 0, 1, 0x14, 2, 0], label: 'Windows shortcut' },
	{ bytes: [0x50, 0x4b, 3, 4], label: 'Zip archive', archive: true },
	{ bytes: [0x52, 0x61, 0x72, 0x21, 0x1a, 7], label: 'RAR archive', archive: true },
	{ bytes: [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c], label: '7-Zip archive', archive: true },
	{ bytes: [0x4d, 0x53, 0x43, 0x46], label: 'Cabinet archive', archive: true },
	{ bytes: [0x1f, 0x8b], label: 'Gzip archive', archive: true },
	{ bytes: [0x75, 0x73, 0x74, 0x61, 0x72], at: 257, label: 'Tar archive', archive: true }
];

/** Zip and OLE containers that are something else to the user, and text formats without a magic. */
const EXTENSIONS: Record<string, string> = {
	docx: 'Office document',
	docm: 'Office document',
	xlsx: 'Office document',
	xlsm: 'Office document',
	pptx: 'Office document',
	pptm: 'Office document',
	apk: 'Android app',
	jar: 'Java archive',
	msi: 'Windows installer',
	ps1: 'PowerShell script',
	bat: 'Batch script',
	cmd: 'Batch script',
	vbs: 'VBScript',
	js: 'JavaScript',
	hta: 'HTML application',
	sh: 'Shell script',
	py: 'Python script'
};

/**
 * What a file looks like, from its first bytes and its extension. Only for
 * display before the upload: the server identifies the file itself.
 */
export function fileKind(name: string, head: Uint8Array): FileKind | null {
	const magic = MAGIC.find(({ bytes, at = 0 }) => bytes.every((b, i) => head[at + i] === b));
	const byName = EXTENSIONS[name.slice(name.lastIndexOf('.') + 1).toLowerCase()];
	const container = !magic || magic.label === 'Zip archive' || magic.label === 'Office document';
	if (byName && container) return { label: byName, archive: false };
	return magic ? { label: magic.label, archive: magic.archive ?? false } : null;
}
