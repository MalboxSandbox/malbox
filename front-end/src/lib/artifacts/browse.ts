import type { Indicator, Ttp } from '#lib/api/types.ts';
import type { ArtifactView } from './view.ts';

/**
 * How the Artifacts tab sorts a run's files into groups, names them, finds
 * them and puts the telling ones first.
 */

export type ArtifactKind =
	| 'exe'
	| 'code'
	| 'document'
	| 'archive'
	| 'cert'
	| 'packed'
	| 'capture'
	| 'data'
	| 'output'
	| 'other'
	| 'image';

/** The groups in the order the tab shows them: the most telling first, images last. */
export const KINDS: readonly { id: ArtifactKind; label: string; short: string }[] = [
	{ id: 'exe', label: 'Executables', short: 'Executables' },
	{ id: 'code', label: 'Scripts and source code', short: 'Code' },
	{ id: 'document', label: 'Documents', short: 'Documents' },
	{ id: 'archive', label: 'Archives', short: 'Archives' },
	{ id: 'cert', label: 'Certificates and keys', short: 'Certificates' },
	{ id: 'packed', label: 'Bundled libraries', short: 'Libraries' },
	{ id: 'capture', label: 'Captures', short: 'Captures' },
	{ id: 'data', label: 'Text and data', short: 'Text' },
	{ id: 'output', label: 'Plugin outputs', short: 'Outputs' },
	{ id: 'other', label: 'Other files', short: 'Other' },
	{ id: 'image', label: 'Images', short: 'Images' }
];

const EXT_KIND: Record<string, ArtifactKind> = {
	exe: 'exe',
	dll: 'exe',
	sys: 'exe',
	scr: 'exe',
	cpl: 'exe',
	ocx: 'exe',
	elf: 'exe',
	so: 'exe',
	msi: 'exe',
	png: 'image',
	jpg: 'image',
	jpeg: 'image',
	gif: 'image',
	bmp: 'image',
	webp: 'image',
	ico: 'image',
	svg: 'image',
	tif: 'image',
	tiff: 'image',
	cs: 'code',
	vb: 'code',
	py: 'code',
	js: 'code',
	ts: 'code',
	ps1: 'code',
	psm1: 'code',
	vbs: 'code',
	vba: 'code',
	bat: 'code',
	cmd: 'code',
	sh: 'code',
	hta: 'code',
	php: 'code',
	c: 'code',
	cpp: 'code',
	h: 'code',
	java: 'code',
	go: 'code',
	rs: 'code',
	lua: 'code',
	pdf: 'document',
	doc: 'document',
	docx: 'document',
	docm: 'document',
	xls: 'document',
	xlsx: 'document',
	xlsm: 'document',
	ppt: 'document',
	pptx: 'document',
	rtf: 'document',
	one: 'document',
	lnk: 'document',
	zip: 'archive',
	rar: 'archive',
	'7z': 'archive',
	tar: 'archive',
	gz: 'archive',
	tgz: 'archive',
	xz: 'archive',
	bz2: 'archive',
	cab: 'archive',
	iso: 'archive',
	img: 'archive',
	jar: 'archive',
	apk: 'archive',
	p12: 'cert',
	pfx: 'cert',
	pem: 'cert',
	cer: 'cert',
	crt: 'cert',
	der: 'cert',
	key: 'cert',
	p7b: 'cert',
	txt: 'data',
	log: 'data',
	csv: 'data',
	json: 'data',
	xml: 'data',
	ini: 'data',
	cfg: 'data',
	conf: 'data',
	yaml: 'data',
	yml: 'data',
	html: 'data',
	htm: 'data'
};

const TYPE_KIND: Record<string, ArtifactKind> = {
	executable: 'exe',
	code: 'code',
	script: 'code',
	document: 'document',
	archive: 'archive',
	image: 'image',
	text: 'data'
};

/** A hash spelled out in a name, such as a decompiled sample's; shortened for display. */
const HASH = /[0-9a-f]{40,}/gi;

/** A name with any hash in it cut to its ends, such as `b5b83402…2102f.cs`. */
export function shortenHashes(name: string): string {
	return name.replace(HASH, (h) => `${h.slice(0, 8)}…${h.slice(-5)}`);
}

/** Costura stores the .NET libraries it bundles as `costura.<name>.dll.compressed`. */
const COSTURA = /^costura\.(.+)\.compressed$/i;

function extOf(name: string): string {
	const dot = name.lastIndexOf('.');
	return dot > 0 ? name.slice(dot + 1).toLowerCase() : '';
}

/** Which group a file goes in: by what was identified, else by its name. */
export function kindOf(
	v: Pick<ArtifactView, 'name' | 'type' | 'relation' | 'group' | 'format'>
): ArtifactKind {
	if (v.relation === 'memdump' || v.relation === 'pcap') return 'capture';
	if (COSTURA.test(v.name)) return 'packed';
	const top = v.type && v.type !== 'unknown' ? v.type.split('/')[0] : '';
	const byExt = EXT_KIND[extOf(v.name)];
	// An image or text a plugin wrote (a screenshot, decoded data) stays with its kind.
	const kind = TYPE_KIND[top] ?? byExt ?? (v.format === 'json' ? 'data' : null);
	if (kind) return kind;
	return v.group === 'output' ? 'output' : 'other';
}

const LANG: Record<string, string> = {
	csharp: 'C#',
	vbnet: 'VB.NET',
	python: 'Python',
	javascript: 'JavaScript',
	typescript: 'TypeScript',
	powershell: 'PowerShell',
	vbscript: 'VBScript',
	vba: 'VBA',
	batch: 'Batch',
	shell: 'Shell',
	php: 'PHP',
	java: 'Java',
	c: 'C',
	cpp: 'C++',
	go: 'Go',
	rust: 'Rust',
	lua: 'Lua'
};

const EXE: Record<string, string> = {
	pe32: 'Windows executable, 32-bit',
	pe64: 'Windows executable, 64-bit',
	dll32: 'Windows DLL, 32-bit',
	dll64: 'Windows DLL, 64-bit',
	dll: 'Windows DLL',
	dotnet: '.NET executable',
	driver: 'Windows driver',
	elf32: 'Linux executable, 32-bit',
	elf64: 'Linux executable, 64-bit',
	macho: 'macOS executable'
};

/** Names of files the identification leaves unknown, by extension. */
const EXT_LABEL: Record<string, string> = {
	p12: 'PKCS #12 certificate store',
	pfx: 'PKCS #12 certificate store',
	pem: 'PEM certificate or key',
	cer: 'Certificate',
	crt: 'Certificate',
	der: 'Certificate',
	key: 'Private key'
};

/** A readable name for an identified type such as `executable/windows/dll64`. */
export function typeLabel(type: string | null, name = ''): string {
	if (!type || type === 'unknown') {
		const ext = extOf(name);
		if (EXT_LABEL[ext]) return EXT_LABEL[ext];
		return COSTURA.test(name)
			? 'Compressed library'
			: ext
				? `${ext.toUpperCase()} file`
				: 'Unknown type';
	}
	const parts = type.split('/');
	const top = parts[0];
	const last = parts[parts.length - 1];
	if (top === 'executable') return EXE[last] ?? 'Executable';
	if (top === 'code' || top === 'script')
		return `${LANG[last] ?? last.toUpperCase()} ${top === 'code' ? 'source' : 'script'}`;
	if (top === 'image') return last === 'icon' ? 'Icon' : `${last.toUpperCase()} image`;
	if (top === 'archive') return `${last.toUpperCase()} archive`;
	if (top === 'document') return `${last.toUpperCase()} document`;
	if (top === 'text') return last === 'plain' ? 'Text' : `${last.toUpperCase()} text`;
	if (type === 'memdump') return 'Memory dump';
	if (type === 'pcap') return 'Network capture';
	return type;
}

/** Where a file sits and what it is called there, once shared prefixes are folded. */
export interface Placement {
	/** Folder or resource namespace, such as `Server.Resources.BrandIcons`; empty when none. */
	folder: string;
	/** The name without the folder. */
	name: string;
}

/**
 * Fold the prefix that names share. Embedded .NET resources are named
 * `Namespace.Sub.file.ext`; when three or more files share everything but
 * the last two parts, that part becomes their folder. Costura's bundled
 * libraries go in `costura` under the name of the library.
 */
export function placements(views: readonly ArtifactView[]): Map<number, Placement> {
	const prefix = (name: string): string | null => {
		const parts = name.split('.');
		return parts.length >= 4 ? parts.slice(0, -2).join('.') : null;
	};
	const counts = new Map<string, number>();
	for (const v of views) {
		const p = prefix(v.name);
		if (p) counts.set(p, (counts.get(p) ?? 0) + 1);
	}
	const out = new Map<number, Placement>();
	const put = (id: number, folder: string, name: string) =>
		out.set(id, { folder, name: shortenHashes(name) });
	for (const v of views) {
		const costura = v.name.match(COSTURA);
		const p = prefix(v.name);
		if (costura) put(v.id, 'costura', costura[1]);
		else if (p && (counts.get(p) ?? 0) >= 3) put(v.id, p, v.name.slice(p.length + 1));
		else put(v.id, v.path.slice(0, Math.max(0, v.path.length - v.name.length - 1)), v.name);
	}
	return out;
}

/**
 * Image files by the folder they sat in, largest folder first and the files
 * with no folder (key `''`) last.
 */
export function imageFolders(
	files: readonly ArtifactView[],
	place: ReadonlyMap<number, Placement>
): { key: string; files: ArtifactView[] }[] {
	const byFolder = new Map<string, ArtifactView[]>();
	for (const v of files) {
		const f = place.get(v.id)?.folder ?? '';
		byFolder.set(f, [...(byFolder.get(f) ?? []), v]);
	}
	return [...byFolder]
		.sort((a, b) => (a[0] === '' ? 1 : 0) - (b[0] === '' ? 1 : 0) || b[1].length - a[1].length)
		.map(([key, list]) => ({ key, files: list }));
}

/** The page anchor (`section-…` id) of a kind's group on the Artifacts tab. */
export function kindAnchor(kind: ArtifactKind): string {
	return `art-${kind}`;
}

/** The page anchor of an image folder's heading on the Artifacts tab. */
export function folderAnchor(key: string): string {
	return `art-image-${key.replace(/[^A-Za-z0-9]+/g, '-').toLowerCase() || 'other'}`;
}

/** What a file's own report says about it: its ATT&CK techniques and indicators. */
export interface ArtifactHighlights {
	ttps: Ttp[];
	indicators: Indicator[];
}

/** Indicators every PE has many of; they are in the file's report, not worth a line here. */
const ROUTINE = new Set([
	'file.pe.import',
	'file.pe.export',
	'file.pe.imphash',
	'file.pe.section',
	'file.name'
]);

export function notableIndicators(h: ArtifactHighlights | undefined): Indicator[] {
	return h ? h.indicators.filter((i) => !ROUTINE.has(i.kind)) : [];
}

function plural(n: number, one: string, many = `${one}s`): string {
	return `${n.toLocaleString('en-US')} ${n === 1 ? one : many}`;
}

/** The line under a file's name: what it is, then what its analysis found. */
export function summaryLine(
	v: ArtifactView,
	kind: ArtifactKind,
	h: ArtifactHighlights | undefined
): string {
	const parts: string[] = [kind === 'packed' ? 'Costura, compressed' : typeLabel(v.type, v.name)];
	if (/(^|\/)decompiled\//i.test(v.path)) parts.push('Decompiled from the sample');
	if (h) {
		const ttps = new Set(h.ttps.map((t) => t.id)).size;
		const found = notableIndicators(h).length;
		if (ttps) parts.push(plural(ttps, 'ATT&CK technique'));
		if (found) parts.push(plural(found, 'indicator'));
	}
	return parts.join(' · ');
}

/** Text a search looks in: names, type, folder and hash. */
export function haystack(v: ArtifactView, place: Placement | undefined): string {
	return [v.path, v.type ?? '', typeLabel(v.type, v.name), place?.folder ?? '', v.sha256 ?? '']
		.join('\n')
		.toLowerCase();
}

/** The name split around the first match of the query, to highlight it. */
export function highlight(name: string, query: string): [string, string, string] {
	const q = query.trim().toLowerCase();
	const at = q ? name.toLowerCase().indexOf(q) : -1;
	return at < 0
		? [name, '', '']
		: [name.slice(0, at), name.slice(at, at + q.length), name.slice(at + q.length)];
}

export type ArtifactSort = 'notable' | 'name' | 'size';

export const SORTS: readonly { id: ArtifactSort; label: string }[] = [
	{ id: 'notable', label: 'Notable first' },
	{ id: 'name', label: 'Name' },
	{ id: 'size', label: 'Largest first' }
];

const VERDICT_RANK: Record<string, number> = { malicious: 3, suspicious: 2, unknown: 1 };

/** Compare two files for a sort. Notable: worst verdict, then most found, then by name. */
export function compare(
	sort: ArtifactSort,
	name: (v: ArtifactView) => string,
	highlights: (id: number) => ArtifactHighlights | undefined
): (a: ArtifactView, b: ArtifactView) => number {
	const byName = (a: ArtifactView, b: ArtifactView) =>
		name(a).localeCompare(name(b), 'en', { numeric: true, sensitivity: 'base' });
	if (sort === 'name') return byName;
	if (sort === 'size') return (a, b) => b.sizeBytes - a.sizeBytes || byName(a, b);
	const found = (v: ArtifactView) => {
		const h = highlights(v.id);
		return h ? new Set(h.ttps.map((t) => t.id)).size * 4 + notableIndicators(h).length : 0;
	};
	const verdict = (v: ArtifactView) => VERDICT_RANK[v.verdict?.classification ?? ''] ?? 0;
	return (a, b) => verdict(b) - verdict(a) || found(b) - found(a) || byName(a, b);
}
