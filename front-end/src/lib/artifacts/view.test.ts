import { describe, it, expect } from 'vitest';
import {
	artifactTag,
	fromArtifactLink,
	taskArtifactViews,
	taskTelemetryViews,
	toPreviewLink
} from './view';
import type { ArtifactEdge, ArtifactRelation, TaskArtifact, TaskTree } from '#lib/api/types.ts';

function artifact(
	id: number,
	name: string,
	relation: ArtifactRelation,
	extra: Partial<TaskArtifact> = {}
): TaskArtifact {
	return {
		id,
		sha256: String(id).padStart(64, '0'),
		size_bytes: 10,
		analyze: relation !== 'output',
		sample_id: id,
		depth: relation === 'root' ? 0 : 1,
		artifact_type: 'text/plain',
		mime: 'text/plain',
		state: 'done',
		drop_reason: null,
		artifact_rule: null,
		priority: 1,
		canceled_by: null,
		promoted_task_id: null,
		name,
		relation,
		verdict: null,
		content_url: `/v1/tasks/1/artifacts/${id}/content`,
		identification: null,
		...extra
	};
}

function edge(
	parent: number,
	child: number,
	relation: ArtifactRelation,
	source_plugin: string | null = null
): ArtifactEdge {
	return {
		parent_artifact_id: parent,
		child_artifact_id: child,
		relation,
		name: null,
		source_job_id: null,
		source_plugin
	};
}

function tree(artifacts: TaskArtifact[], edges: ArtifactEdge[]): TaskTree {
	return { task_id: 1, root_artifact_id: 1, artifacts, edges, jobs: [], gaps: [] };
}

describe('taskArtifactViews', () => {
	it('leaves out the submitted sample', () => {
		const views = taskArtifactViews(tree([artifact(1, 'sample.exe', 'root')], []));
		expect(views).toEqual([]);
	});

	it('groups files, then captures, then outputs, each by id', () => {
		const views = taskArtifactViews(
			tree(
				[
					artifact(1, 'sample.exe', 'root'),
					artifact(2, 'shot.png', 'output'),
					artifact(3, 'net.pcap', 'pcap'),
					artifact(4, 'drop.exe', 'dropped'),
					artifact(5, 'lsass.dmp', 'memdump'),
					artifact(6, 'stage2.dll', 'unpacked')
				],
				[]
			)
		);
		expect(views.map((v) => [v.name, v.group])).toEqual([
			['drop.exe', 'file'],
			['stage2.dll', 'file'],
			['net.pcap', 'capture'],
			['lsass.dmp', 'capture'],
			['shot.png', 'output']
		]);
	});

	it('lists behaviour telemetry with the logs, not with the files', () => {
		const run = tree(
			[
				artifact(1, 'sample.exe', 'root'),
				artifact(2, 'recording', 'telemetry'),
				artifact(3, 'network.pcap', 'pcap')
			],
			[]
		);
		expect(taskArtifactViews(run).map((v) => v.id)).toEqual([3]);
		const [v] = taskTelemetryViews(run);
		expect([v.id, v.group]).toEqual([2, 'capture']);
	});

	it('takes the producing plugin and parent from the first parent edge', () => {
		const views = taskArtifactViews(
			tree(
				[
					artifact(1, 'sample.exe', 'root'),
					artifact(2, 'stage2.dll', 'unpacked'),
					artifact(3, 'C:\\out\\config.json', 'output')
				],
				[
					edge(1, 2, 'unpacked', 'upx'),
					edge(2, 3, 'output', 'config-extractor'),
					edge(1, 3, 'output', 'other')
				]
			)
		);
		expect(views[0]).toMatchObject({ producedBy: 'upx', parentId: 1, parentName: 'sample.exe' });
		expect(views[1]).toMatchObject({
			name: 'config.json',
			path: 'C:\\out\\config.json',
			producedBy: 'config-extractor',
			parentName: 'stage2.dll'
		});
	});

	it('keeps state, drop reason and verdict', () => {
		const [v] = taskArtifactViews(
			tree(
				[
					artifact(1, 'sample.exe', 'root'),
					artifact(2, 'readme.txt', 'dropped', {
						state: 'dropped',
						drop_reason: 'max_depth',
						verdict: { classification: 'malicious', score: 90 }
					})
				],
				[]
			)
		);
		expect(v).toMatchObject({
			state: 'dropped',
			dropReason: 'max_depth',
			verdict: { classification: 'malicious', score: 90 }
		});
	});

	it('keeps why a canceled file was canceled', () => {
		const [v] = taskArtifactViews(
			tree(
				[
					artifact(1, 'sample.exe', 'root'),
					artifact(2, 'dump.exe', 'unpacked', {
						state: 'canceled',
						canceled_by: 'artifact_deadline'
					})
				],
				[]
			)
		);
		expect(v).toMatchObject({ state: 'canceled', canceledBy: 'artifact_deadline' });
	});
});

describe('artifactTag', () => {
	it('prefers a short extension', () => {
		expect(artifactTag('payload_stage2.dll', 'pe/dll')).toBe('DLL');
		expect(artifactTag('dir/capture.pcap', null)).toBe('PCAP');
	});

	it('falls back to the type, then BIN', () => {
		expect(artifactTag('lsass_680', 'memdump')).toBe('DMP');
		expect(artifactTag('payload', 'pe/exe')).toBe('EXE');
		expect(artifactTag('archive.backup', 'unknown')).toBe('BIN');
		expect(artifactTag('blob', null)).toBe('BIN');
	});
});

describe('plugin links', () => {
	it('round-trips a link through the view for preview', () => {
		const link = {
			result_name: 'out/report.json',
			format: 'json',
			size_bytes: 42,
			url: '/v1/tasks/1/artifacts/9/content',
			artifact_id: 9,
			analyze: false
		};
		const view = fromArtifactLink(link, 'yara');
		expect(view).toMatchObject({ name: 'report.json', group: 'output', producedBy: 'yara' });
		expect(toPreviewLink(view)).toEqual(link);
	});

	it('has no preview link without content', () => {
		const [v] = taskArtifactViews(
			tree(
				[artifact(1, 'sample.exe', 'root'), artifact(2, 'x.bin', 'dropped', { content_url: null })],
				[]
			)
		);
		expect(toPreviewLink(v)).toBeNull();
	});
});
