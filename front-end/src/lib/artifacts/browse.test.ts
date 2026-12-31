import { describe, expect, it } from 'vitest';
import {
	compare,
	folderAnchor,
	haystack,
	highlight,
	imageFolders,
	kindAnchor,
	kindOf,
	placements,
	summaryLine,
	typeLabel
} from './browse';
import type { ArtifactView } from './view';

function view(id: number, path: string, extra: Partial<ArtifactView> = {}): ArtifactView {
	const name = path.split('/').pop()!;
	return {
		id,
		path,
		name,
		type: null,
		tag: 'BIN',
		sizeBytes: 100,
		url: null,
		sha256: String(id).padStart(64, '0'),
		group: 'file',
		relation: 'extracted',
		producedBy: 'tools',
		parentId: 1,
		parentName: 'sample.exe',
		state: 'done',
		dropReason: null,
		canceledBy: null,
		artifactRule: null,
		verdict: null,
		analyze: true,
		format: 'bytes',
		identification: null,
		...extra
	};
}

describe('kindOf', () => {
	it('sorts by identified type, then by name', () => {
		expect(kindOf(view(2, 'a/x.dll', { type: 'executable/windows/dll64' }))).toBe('exe');
		expect(kindOf(view(3, 'a/x.cs', { type: 'code/csharp' }))).toBe('code');
		expect(kindOf(view(4, 'a/x.png', { type: 'image/png' }))).toBe('image');
		expect(kindOf(view(5, 'a/Server.p12', { type: 'unknown' }))).toBe('cert');
		expect(kindOf(view(6, 'a/b.zip', { type: 'archive/zip' }))).toBe('archive');
		expect(kindOf(view(7, 'a/blob', { type: 'unknown' }))).toBe('other');
	});
	it('knows Costura bundles, captures and plugin outputs', () => {
		expect(kindOf(view(2, 'r/costura.dnlib.dll.compressed', { type: 'unknown' }))).toBe('packed');
		expect(kindOf(view(3, 'dump.dmp', { relation: 'memdump', group: 'capture' }))).toBe('capture');
		expect(kindOf(view(4, 'notes.bin', { relation: 'output', group: 'output' }))).toBe('output');
		expect(kindOf(view(5, 'shot.png', { relation: 'output', group: 'output' }))).toBe('image');
	});
});

describe('typeLabel', () => {
	it('names common types', () => {
		expect(typeLabel('executable/windows/dll64')).toBe('Windows DLL, 64-bit');
		expect(typeLabel('code/csharp')).toBe('C# source');
		expect(typeLabel('image/png')).toBe('PNG image');
		expect(typeLabel('image/icon')).toBe('Icon');
		expect(typeLabel('archive/zip')).toBe('ZIP archive');
		expect(typeLabel('unknown', 'a.p12')).toBe('PKCS #12 certificate store');
		expect(typeLabel('unknown', 'a.xyz')).toBe('XYZ file');
		expect(typeLabel(null, 'blob')).toBe('Unknown type');
	});
});

describe('placements', () => {
	it('folds a resource namespace three or more files share', () => {
		const views = [
			view(2, 'res/Server.Resources.BrandIcons.avast.png'),
			view(3, 'res/Server.Resources.BrandIcons.avg.png'),
			view(4, 'res/Server.Resources.BrandIcons.eset.png'),
			view(5, 'res/Server.Resources.Core.dll'),
			view(6, 'res/costura.system.memory.dll.compressed'),
			view(7, 'res/my.report.v2.pdf'),
			view(8, 'dotnet/decompiled/' + 'ab'.repeat(32) + '.cs')
		];
		const p = placements(views);
		expect(p.get(2)).toEqual({ folder: 'Server.Resources.BrandIcons', name: 'avast.png' });
		expect(p.get(5)).toEqual({ folder: 'res', name: 'Server.Resources.Core.dll' });
		expect(p.get(6)).toEqual({ folder: 'costura', name: 'system.memory.dll' });
		expect(p.get(7)).toEqual({ folder: 'res', name: 'my.report.v2.pdf' });
		expect(p.get(8)?.name).toBe('abababab…babab.cs');
	});
});

describe('search and order', () => {
	it('finds by name, type or hash and splits the match', () => {
		const v = view(2, 'res/ServerCertificate.p12', { type: 'unknown' });
		const hay = haystack(v, undefined);
		expect(hay.includes('cert')).toBe(true);
		expect(hay.includes('0000000002')).toBe(true);
		expect(highlight('ServerCertificate.p12', 'CERT')).toEqual(['Server', 'Cert', 'ificate.p12']);
		expect(highlight('a.png', '')).toEqual(['a.png', '', '']);
	});
	it('puts the worst verdict, then the most found, first', () => {
		const a = view(2, 'a.dll');
		const b = view(3, 'b.dll');
		const c = view(4, 'c.dll', { verdict: { classification: 'malicious', score: 90 } });
		const found = new Map([
			[3, { ttps: [{ id: 'T1055', name: 'Process Injection' }], indicators: [] }]
		]);
		const sorted = [a, b, c].sort(
			compare(
				'notable',
				(v) => v.name,
				(id) => found.get(id)
			)
		);
		expect(sorted.map((v) => v.id)).toEqual([4, 3, 2]);
		expect(
			[a, b, c]
				.sort(
					compare(
						'size',
						(v) => v.name,
						() => undefined
					)
				)
				.map((v) => v.id)
		).toEqual([2, 3, 4]);
	});
});

describe('summaryLine', () => {
	it('says what the file is, then what its report found', () => {
		const v = view(2, 'res/x.dll', { type: 'executable/windows/dll64' });
		const h = {
			ttps: [
				{ id: 'T1055', name: 'Process Injection' },
				{ id: 'T1055', name: 'Process Injection' },
				{ id: 'T1115', name: 'Clipboard Data' }
			],
			indicators: [
				{ kind: 'file.pe.import', value: 'kernel32!LoadLibraryW' },
				{ kind: 'file.pe.pdb_path', value: 'C:\\x.pdb' }
			]
		};
		expect(summaryLine(v, 'exe', h)).toBe(
			'Windows DLL, 64-bit · 2 ATT&CK techniques · 1 indicator'
		);
		expect(
			summaryLine(view(3, 'dotnet/decompiled/x.cs', { type: 'code/csharp' }), 'code', undefined)
		).toBe('C# source · Decompiled from the sample');
	});
});

describe('imageFolders', () => {
	it('puts the largest folder first and loose files last', () => {
		const files = [
			view(2, 'r/app.ico'),
			view(3, 'r/Server.Resources.Hvnc.chrome.png'),
			view(4, 'r/Server.Resources.Brand.avast.png'),
			view(5, 'r/Server.Resources.Brand.avg.png'),
			view(6, 'r/Server.Resources.Brand.eset.png'),
			view(7, 'r/Server.Resources.Hvnc.edge.png'),
			view(8, 'r/Server.Resources.Hvnc.cmd.png'),
			view(9, 'r/Server.Resources.Brand.k7.png')
		];
		const found = imageFolders(files, placements(files));
		expect(found.map((f) => [f.key, f.files.length])).toEqual([
			['Server.Resources.Brand', 4],
			['Server.Resources.Hvnc', 3],
			['r', 1]
		]);
	});
});

describe('anchors', () => {
	it('names kind groups and image folders for the page', () => {
		expect(kindAnchor('exe')).toBe('art-exe');
		expect(folderAnchor('Server.Resources.BrandIcons')).toBe(
			'art-image-server-resources-brandicons'
		);
		expect(folderAnchor('')).toBe('art-image-other');
	});
});
