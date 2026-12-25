import { expect, it } from 'vitest';
import type { ArtifactLink } from '#lib/api/types.ts';
import { buildProcessGraph } from '#lib/report/processes.ts';
import { DEMO_TREE } from '#lib/report/processes.fixture.ts';
import { processFiles } from './files.ts';

const artifacts = ['svchost.exe', 'lsass_680.dmp', 'capture.pcap', 'readme_2264.txt'].map(
	(result_name, i): ArtifactLink => ({
		result_name,
		format: 'bytes',
		size_bytes: 10,
		url: `/v1/${i}`,
		artifact_id: i,
		analyze: false
	})
);
const graph = buildProcessGraph(DEMO_TREE);
const files = (id: string) => processFiles(graph.nodes.find((n) => n.id === id)!, artifacts);

it('matches files to the process or destination they are about', () => {
	expect(files('680').dump?.result_name).toBe('lsass_680.dmp');
	expect(files('4120')).toMatchObject({
		dump: null,
		capture: null,
		binary: { result_name: 'svchost.exe' },
		written: [{ path: 'lsass_680.dmp', name: 'lsass_680.dmp', link: { artifact_id: 1 } }]
	});
	expect(files('2264')).toEqual({ dump: null, capture: null, binary: null, written: [] });
	expect(files('203.0.113.42:443').capture?.result_name).toBe('capture.pcap');
});

it('lists written files by name, without the folders around them', () => {
	const node = {
		...graph.nodes[0],
		files: [
			'C:\\Users\\a',
			'C:\\Users\\a\\x',
			'C:\\users\\a\\x\\one.dll',
			'C:\\Users\\a\\two.cfg',
			'D:\\'
		]
	};
	expect(processFiles(node, []).written.map((f) => [f.name, f.path])).toEqual([
		['one.dll', 'C:\\users\\a\\x\\one.dll'],
		['two.cfg', 'C:\\Users\\a\\two.cfg']
	]);
});
