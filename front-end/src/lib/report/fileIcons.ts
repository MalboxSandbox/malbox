import type { ArtifactGroup, ArtifactView } from '#lib/artifacts/view.ts';

/** Stroke icon paths (24×24) for each kind of file the report shows. */
const ICONS = {
	pe: 'M16 14a2 2 0 0 1 2 2v2a2 2 0 0 1-4 0v-2a2 2 0 0 1 2-2zM8 4a2 2 0 0 1 2 2v2a2 2 0 0 1-4 0V6a2 2 0 0 1 2-2zM6 20h4M14 10h4M6 14h2v6M14 4h2v6',
	script:
		'M10 12.5 8 15l2 2.5M14 12.5l2 2.5-2 2.5M14 2v4a2 2 0 0 0 2 2h4M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7z',
	text: 'M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7ZM14 2v4a2 2 0 0 0 2 2h4M10 9H8M16 13H8M16 17H8',
	memdump:
		'M6 19v-3M10 19v-3M14 19v-3M18 19v-3M8 11V9M16 11V9M12 11V9M2 15h20M2 7a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v1.1a2 2 0 0 0 0 3.837V17a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2v-5.1a2 2 0 0 0 0-3.837Z',
	pcap: 'M17 16h4a1 1 0 0 1 1 1v4a1 1 0 0 1-1 1h-4a1 1 0 0 1-1-1v-4a1 1 0 0 1 1-1zM3 16h4a1 1 0 0 1 1 1v4a1 1 0 0 1-1 1H3a1 1 0 0 1-1-1v-4a1 1 0 0 1 1-1zM10 2h4a1 1 0 0 1 1 1v4a1 1 0 0 1-1 1h-4a1 1 0 0 1-1-1V3a1 1 0 0 1 1-1zM5 16v-3a1 1 0 0 1 1-1h12a1 1 0 0 1 1 1v3M12 12V8',
	image:
		'M5 3h14a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2zM7 9a2 2 0 1 0 4 0a2 2 0 1 0-4 0M21 15l-3.086-3.086a2 2 0 0 0-2.828 0L6 21',
	csv: 'M5 3h14a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2zM3 9h18M3 15h18M9 9v12M15 9v12',
	archive: 'M3 4h18v4H3zM5 8v11a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8M10 12h4',
	telemetry:
		'M22 12h-2.48a2 2 0 0 0-1.93 1.46l-2.35 8.36a.25.25 0 0 1-.48 0L9.24 2.18a.25.25 0 0 0-.48 0l-2.35 8.36A2 2 0 0 1 4.49 12H2',
	json: 'M8 3H7a2 2 0 0 0-2 2v5a2 2 0 0 1-2 2 2 2 0 0 1 2 2v5a2 2 0 0 0 2 2h1M16 21h1a2 2 0 0 0 2-2v-5a2 2 0 0 1 2-2 2 2 0 0 1-2-2V5a2 2 0 0 0-2-2h-1',
	file: 'M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7ZM14 2v4a2 2 0 0 0 2 2h4'
} as const;

export type FileKind = keyof typeof ICONS;

const BY_TAG: Record<string, FileKind> = {
	EXE: 'pe',
	DLL: 'pe',
	SYS: 'pe',
	SCR: 'pe',
	CPL: 'pe',
	OCX: 'pe',
	ELF: 'pe',
	PS1: 'script',
	JS: 'script',
	VBS: 'script',
	BAT: 'script',
	CMD: 'script',
	PY: 'script',
	SH: 'script',
	HTA: 'script',
	PNG: 'image',
	JPG: 'image',
	JPEG: 'image',
	GIF: 'image',
	BMP: 'image',
	CSV: 'csv',
	TXT: 'text',
	LOG: 'text',
	JSON: 'json',
	XML: 'text',
	ZIP: 'archive',
	RAR: 'archive',
	'7Z': 'archive',
	DMP: 'memdump',
	PCAP: 'pcap'
};

/** What kind of file an artifact is, for its icon. */
export function fileKind(v: Pick<ArtifactView, 'tag' | 'type' | 'relation'>): FileKind {
	if (v.relation === 'memdump') return 'memdump';
	if (v.relation === 'pcap') return 'pcap';
	if (v.relation === 'telemetry') return 'telemetry';
	const byTag = BY_TAG[v.tag];
	if (byTag) return byTag;
	if (v.type?.startsWith('executable') || v.type?.startsWith('pe')) return 'pe';
	return 'file';
}

export function fileIcon(v: Pick<ArtifactView, 'tag' | 'type' | 'relation'>): string {
	return ICONS[fileKind(v)];
}

/** Tint classes of a file's icon tile: blue for files, violet for captures, grey otherwise. */
export function fileTint(group: ArtifactGroup | null): string {
	if (group === 'file') return 'bg-[var(--color-accent)]/12 text-[#8b9cfc]';
	if (group === 'capture') return 'bg-purple-400/12 text-purple-300';
	return 'bg-[var(--color-bg-card)] text-[var(--color-text-secondary)]';
}
