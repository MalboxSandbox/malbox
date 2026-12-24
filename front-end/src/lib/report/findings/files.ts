import type { ArtifactView } from '#lib/artifacts/view.ts';
import { formatBytes } from '#lib/api/format.ts';
import { ICONS } from './icons.ts';
import {
	cutName,
	cutPath,
	plural,
	unique,
	type Actor,
	type DetailAction,
	type DetailRow,
	type Details,
	type FindingItem,
	type FindingSet,
	type Segment
} from './item.ts';
import { timeText, type RunInfo } from './run.ts';
import { addSeen, firstSeen, seenBy, type Seen } from './seen.ts';
import { extras, text, type FindingTable } from './tables.ts';

/** Files: what a run wrote to disk, or what was found inside a file. */

export type FileType =
	| 'program'
	| 'script'
	| 'archive'
	| 'image'
	| 'config'
	| 'key'
	| 'temp'
	| 'folder'
	| 'file';

const LABELS: Record<FileType, string> = {
	program: 'Program',
	script: 'Script',
	archive: 'Archive',
	image: 'Image',
	config: 'Configuration',
	key: 'RSA key',
	temp: 'Temporary file',
	folder: 'Folder',
	file: 'File'
};

const KINDS: FindingSet['kinds'] = [
	{ id: 'program', label: 'Programs', icon: ICONS.program },
	{ id: 'script', label: 'Scripts', icon: ICONS.script },
	{ id: 'archive', label: 'Archives', icon: ICONS.archive },
	{ id: 'config', label: 'Configuration', icon: ICONS.config },
	{ id: 'key', label: 'Keys', icon: ICONS.key },
	{ id: 'temp', label: 'Temporary', icon: ICONS.temp }
];

const RANKS: Partial<Record<FileType, number>> = { program: 0, folder: 2 };

export function fileType(path: string): FileType {
	const name = path.toLowerCase();
	if (/\.(dll|exe|sys|scr|ocx|cpl|com)$/.test(name)) return 'program';
	if (/\.(ps1|psm1|vbs|vbe|js|jse|bat|cmd|hta|wsf|py|sh)$/.test(name)) return 'script';
	if (/\.(cab|zip|7z|rar|iso|gz|tar|jar|msi)$/.test(name)) return 'archive';
	if (/\.(png|jpe?g|bmp|gif|ico|webp)$/.test(name)) return 'image';
	if (/\\crypto\\rsa\\/.test(name)) return 'key';
	if (/\.(cfg|newcfg|config|ini|json|xml|ya?ml)(\.tmp)?$/.test(name)) return 'config';
	return /\.tmp$/.test(name) ? 'temp' : 'file';
}

const FOLDERS: [RegExp, string][] = [
	[/^[a-z]:\\users\\[^\\]+\\appdata\\local(?=\\|$)/i, '%LOCALAPPDATA%'],
	[/^[a-z]:\\users\\[^\\]+\\appdata\\roaming(?=\\|$)/i, '%APPDATA%'],
	[/^[a-z]:\\users\\[^\\]+(?=\\|$)/i, '%USERPROFILE%'],
	[/^[a-z]:\\programdata(?=\\|$)/i, '%PROGRAMDATA%'],
	[/^[a-z]:\\windows(?=\\|$)/i, '%SystemRoot%']
];

/** A path as Windows names its folders: `%LOCALAPPDATA%\Temp\a.exe`. */
export function shortPath(path: string): string {
	for (const [folder, name] of FOLDERS) {
		if (folder.test(path)) return path.replace(folder, () => name);
	}
	return path;
}

/** Folders at the root of a drive the sandbox keeps its own tools in; their names are random. */
function sandboxFolders(paths: string[]): string[] {
	const roots = paths.map((p) => p.match(/^([a-z]:\\[a-z0-9_]+\\)(cape\\|data\\yara\\)/i)?.[1]);
	return unique(roots.filter((r) => r !== undefined).map((r) => r.toLowerCase()));
}

/** Tools the sandbox runs beside the sample. */
const SANDBOX_TOOL = /PPLinject(64)?\.exe/i;

function cause(path: string): string | undefined {
	if (/\\BreadcrumbStore(\\|$)/i.test(path)) return '.NET runtime';
	return /^\\Device\\Mup\\;/i.test(path) ? 'Windows networking' : undefined;
}

/** Folders of a path; the first keeps a leading backslash. */
export function segments(folder: string): Segment[] {
	const names = folder.split('\\').filter(Boolean);
	return names.map((name, i) => ({
		key: name,
		label: i === 0 && folder.startsWith('\\') ? `\\${name}` : name
	}));
}

interface FileRecord {
	path: string;
	shown: string;
	actors: Actor[];
	seen: Seen[];
	extra: [string, string][];
}

const KNOWN = ['time', 'pid', 'image', 'path', 'count'];

/** What the run's processes wrote, one row per path. */
export function writtenFiles(
	tables: FindingTable[],
	run: RunInfo,
	kept: ArtifactView[],
	artifactHref: (id: number) => string
): FindingSet | null {
	const records = new Map<string, FileRecord>();
	for (const table of tables) {
		for (const row of table.rows) {
			const path = text(row, 'path')?.replace(/\\+$/, '');
			if (!path) continue;
			const shown = shortPath(path);
			let record = records.get(shown.toLowerCase());
			if (!record) {
				record = { path, shown, actors: [], seen: [], extra: [] };
				records.set(shown.toLowerCase(), record);
			}
			const pid = text(row, 'pid');
			if (!record.actors.some((a) => a.pid === (pid ?? ''))) {
				record.actors.push(run.actor(pid, text(row, 'image')));
			}
			addSeen(record.seen, {
				report: table.report,
				by: table.seenBy,
				time: text(row, 'time'),
				count: Number(row.count) || 1
			});
			record.extra.push(...extras(table, row, KNOWN));
		}
	}
	const list = [...records.values()];
	const parents = new Set<string>();
	for (const r of list) {
		const names = r.path.toLowerCase().split('\\');
		for (let i = 1; i < names.length; i++) parents.add(names.slice(0, i).join('\\'));
	}
	const sandbox = sandboxFolders(list.map((r) => r.path));
	const names = new Map<string, number>();
	const base = (path: string) => path.split(/[\\/]/).pop()!.toLowerCase();
	for (const r of list) names.set(base(r.path), (names.get(base(r.path)) ?? 0) + 1);

	const items = list
		// A folder with something in it is a branch of the tree already.
		.filter((r) => !parents.has(r.path.toLowerCase()))
		.map((r): { item: FindingItem; record: FileRecord; file: ArtifactView | null } => {
			const at = r.shown.lastIndexOf('\\');
			const name = r.shown.slice(at + 1);
			const folder = r.shown.slice(0, Math.max(at, 0));
			const type = fileType(r.path);
			const sample = r.actors.some((a) => run.isSample(a.pid || null));
			const own =
				sandbox.some((s) => `${r.path.toLowerCase()}\\`.startsWith(s)) || SANDBOX_TOOL.test(r.path);
			const { seconds, time } = firstSeen(r.seen, run);
			const why = cause(r.path);
			// Two files of one name cannot be told apart by name alone.
			const same = kept.filter((v) => base(v.path) === base(r.path));
			const file = same.length === 1 && names.get(base(r.path)) === 1 ? same[0] : null;
			const item: FindingItem = {
				id: r.shown.toLowerCase(),
				name,
				path: segments(folder),
				icon: ICONS[type],
				tone: type === 'program' && sample && !own ? 'accent' : 'quiet',
				cells: { folder: { ...cutPath(folder), title: r.path.slice(0, r.path.lastIndexOf('\\')) } },
				...timeText(seconds, time),
				at: seconds ?? Number.MAX_SAFE_INTEGER,
				rank: RANKS[type] ?? 1,
				kinds: [type],
				scope: own ? 'sandbox' : sample ? 'sample' : 'other',
				actor: r.actors[0],
				cause: why,
				dim: !sample || !!why || own,
				copy: r.path,
				text: [r.path, r.shown, ...r.actors.map((a) => `${a.name} ${a.pid}`)]
					.join(' ')
					.toLowerCase(),
				sort: { name: name.toLowerCase(), folder: r.shown.toLowerCase(), end: seconds ?? 0 },
				...(file && { size: formatBytes(file.sizeBytes) })
			};
			return { item, record: r, file };
		});
	if (items.length === 0) return null;
	const byId = new Map(items.map((x) => [x.item.id, x]));

	const details = (item: FindingItem): Details => {
		const { record, file } = byId.get(item.id)!;
		const type = LABELS[item.kinds[0] as FileType];
		return {
			title: item.name,
			sub: [type, item.size, item.scope === 'sandbox' ? 'Sandbox' : item.cause]
				.filter(Boolean)
				.join(' · '),
			icon: item.icon,
			tone: item.tone,
			actions: file
				? fileActions(file, artifactHref)
				: [{ id: 'path', label: 'Copy path', icon: ICONS.copy, copy: record.path }],
			...(item.hit && { hit: { rule: item.hit } }),
			sections: [
				{
					label: 'Folder',
					type: 'text',
					lines: [record.path.slice(0, record.path.lastIndexOf('\\'))]
				},
				...(file?.sha256
					? [{ label: 'SHA-256', type: 'text' as const, lines: [file.sha256] }]
					: []),
				...(record.extra.length
					? [{ label: 'More', type: 'pairs' as const, pairs: record.extra.slice(0, 12) }]
					: []),
				{ label: 'Written by', type: 'rows', rows: record.actors.map(actorRow) },
				seenBy(record.seen, run, 'write')
			]
		};
	};

	return {
		id: 'files',
		title: 'Files',
		items: items.map((x) => x.item),
		parts: new Map(),
		views: ['tree', 'list'],
		flat: false,
		nameLabel: { tree: 'Name', list: 'Name' },
		nameWidth: { tree: 'minmax(0,1fr)', list: 'minmax(0,1fr)' },
		columns: [
			{ id: 'folder', label: 'Folder', width: 'minmax(0,1.15fr)', view: 'list' },
			...(items.some((x) => x.file) ? [sizeColumn] : [])
		],
		endLabel: 'Time',
		endWidth: 40,
		kinds: KINDS,
		searchable: items.length > 5,
		others: items.some((x) => x.item.scope === 'other'),
		// The sandbox's own tools are listed, but are not what the sample wrote.
		count: (shown) => plural(shown.filter((i) => i.scope !== 'sandbox').length, 'file'),
		details
	};
}

const sizeColumn = { id: 'size', label: 'Size', width: '64px', wide: true, end: true };

export function actorRow(a: Actor): DetailRow {
	return { shape: a.shape, name: a.name, end: a.pid };
}

/** Actions of a file Malbox stored. */
function fileActions(file: ArtifactView, artifactHref: (id: number) => string): DetailAction[] {
	return [
		{ id: 'open', label: 'Open file', icon: ICONS.external, href: artifactHref(file.id) },
		...(file.url
			? [
					{
						id: 'download',
						label: 'Download',
						icon: ICONS.download,
						small: true,
						href: file.url,
						download: file.name
					}
				]
			: []),
		...(file.sha256
			? [{ id: 'hash', label: 'Copy SHA-256', icon: ICONS.copy, small: true, copy: file.sha256 }]
			: [])
	];
}

/**
 * Files static analysis took out of the sample, under the file each came
 * from. The same content found in several places is one file.
 */
export function filesInside(
	views: ArtifactView[],
	artifactHref: (id: number) => string
): FindingSet | null {
	if (views.length === 0) return null;
	const byId = new Map(views.map((v) => [v.id, v]));
	const pathOf = (v: ArtifactView): Segment[] => {
		const out: Segment[] = [];
		const seen = new Set([v.id]);
		let up = v.parentId === null ? undefined : byId.get(v.parentId);
		while (up && !seen.has(up.id)) {
			seen.add(up.id);
			out.unshift({ key: String(up.id), label: up.name });
			up = up.parentId === null ? undefined : byId.get(up.parentId);
		}
		return out;
	};
	const places = (v: ArtifactView) => (v.sha256 ? views.filter((x) => x.sha256 === v.sha256) : [v]);
	const items = views.map((v): FindingItem => {
		const type = v.type?.match(/^(pe|elf|macho|executable)/) ? 'program' : fileType(v.name);
		const path = pathOf(v);
		const same = places(v);
		const where = path.map((s) => s.label).join(' › ') || v.parentName || 'The sample';
		return {
			id: String(v.id),
			key: String(v.id),
			name: v.name,
			path,
			icon: ICONS[type],
			tone: type === 'program' ? 'accent' : 'quiet',
			size: formatBytes(v.sizeBytes),
			cells: {
				where: {
					...cutName(same.length > 1 ? `${same.length} places` : where),
					title: where,
					faint: true
				}
			},
			end: '',
			at: v.id,
			rank: RANKS[type] ?? 1,
			kinds: [type],
			scope: 'sample',
			same: v.sha256 ?? undefined,
			copy: v.path,
			text: [v.path, where, v.type, v.sha256, v.producedBy].join(' ').toLowerCase(),
			sort: { name: v.name.toLowerCase(), where: where.toLowerCase(), size: v.sizeBytes, end: v.id }
		};
	});
	return {
		id: 'files',
		title: 'Files inside',
		items,
		parts: new Map(),
		views: items.some((i) => i.path.length) ? ['tree', 'list'] : ['list'],
		flat: false,
		nameLabel: { tree: 'Name', list: 'Name' },
		nameWidth: { tree: 'minmax(0,1fr)', list: 'minmax(0,1fr)' },
		columns: [
			...(items.some((i) => i.path.length)
				? [{ id: 'where', label: 'Found in', width: 'minmax(0,1.15fr)', view: 'list' as const }]
				: []),
			{ ...sizeColumn, wide: false }
		],
		endLabel: '',
		endWidth: 0,
		kinds: KINDS,
		searchable: items.length > 5,
		others: false,
		count: (shown) => plural(unique(shown.map((i) => i.same ?? i.id)).length, 'file'),
		details: (item) => {
			const v = byId.get(Number(item.id))!;
			const same = places(v);
			const how = { extracted: 'Extracted', unpacked: 'Unpacked', downloaded: 'Downloaded' };
			return {
				title: v.name,
				sub: [LABELS[item.kinds[0] as FileType], item.size].join(' · '),
				icon: item.icon,
				tone: item.tone,
				actions: fileActions(v, artifactHref),
				sections: [
					...(v.sha256 ? [{ label: 'SHA-256', type: 'text' as const, lines: [v.sha256] }] : []),
					{
						label: same.length > 1 ? `Found in ${same.length} places` : 'Found in',
						type: 'rows',
						rows: same.map((x) => ({
							icon: byId.has(x.parentId ?? -1) ? ICONS.archive : ICONS.file,
							name: x.parentName ?? 'The sample',
							sub: x.path === x.name ? undefined : x.path,
							...(same.length > 1 && { pick: String(x.id), on: x.id === v.id })
						}))
					},
					{
						label: 'Source',
						type: 'rows',
						rows: unique(same.map((x) => x.producedBy).filter((p) => p !== null)).map((name) => ({
							tag: true,
							name,
							note:
								v.relation && v.relation in how ? how[v.relation as keyof typeof how] : undefined
						}))
					}
				]
			};
		}
	};
}
