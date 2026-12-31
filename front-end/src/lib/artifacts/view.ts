import type {
	ArtifactLink,
	ArtifactRelation,
	ArtifactState,
	CancelCause,
	Classification,
	DropReason,
	IdentifyTrace,
	TaskArtifact,
	TaskTree
} from '#lib/api/types.ts';
import { auth } from '#lib/stores/auth.svelte.ts';

/**
 * What kind of file an artifact is, for grouping in the report.
 *
 * - `file`: extracted, dropped, unpacked or downloaded; may be analysed as a sample.
 * - `capture`: memory dumps, network captures and behaviour telemetry. The
 *   Artifacts tab lists the first two; telemetry is listed with the run's
 *   logs (see {@link taskTelemetryViews}).
 * - `output`: files a plugin wrote as evidence (screenshots, decoded data).
 */
export type ArtifactGroup = 'file' | 'capture' | 'output';

/** One artifact, in the shape every artifact component takes. */
export interface ArtifactView {
	id: number;
	/** Full name or result path, as the plugin gave it. */
	path: string;
	/** Last path segment of `path`. */
	name: string;
	/** Identified type such as `pe/dll`; null when only a plugin link is known. */
	type: string | null;
	/** Short uppercase label for the file's tile, such as `DLL` or `PCAP`. */
	tag: string;
	sizeBytes: number;
	url: string | null;
	sha256: string | null;
	/** Null for the submitted sample. */
	group: ArtifactGroup | null;
	relation: ArtifactRelation | null;
	/** Plugin that produced the file, from its first parent edge. */
	producedBy: string | null;
	/** Parent artifact the file came from; null for the root and plugin links. */
	parentId: number | null;
	parentName: string | null;
	/** Null when only a plugin link is known (the file is stored). */
	state: ArtifactState | null;
	dropReason: DropReason | null;
	/** Why a canceled file was canceled; null otherwise. */
	canceledBy: CancelCause | null;
	/** Index of the artifact rule that decided the file; null when none did. */
	artifactRule: number | null;
	verdict: { classification: Classification; score: number | null } | null;
	/** True when the file is analysed as a sample of its own. */
	analyze: boolean;
	/** `json` for JSON results, otherwise `bytes`; used to pick a preview. */
	format: string;
	/** How the type was identified; null for plugin links and older artifacts. */
	identification: IdentifyTrace | null;
}

const GROUP: Record<ArtifactRelation, ArtifactGroup | null> = {
	root: null,
	extracted: 'file',
	dropped: 'file',
	unpacked: 'file',
	downloaded: 'file',
	memdump: 'capture',
	pcap: 'capture',
	output: 'output',
	telemetry: 'capture'
};

export const GROUP_ORDER: readonly ArtifactGroup[] = ['file', 'capture', 'output'];

export function groupOf(relation: ArtifactRelation): ArtifactGroup | null {
	return GROUP[relation];
}

export function fileName(path: string): string {
	const idx = Math.max(path.lastIndexOf('/'), path.lastIndexOf('\\'));
	return idx >= 0 ? path.slice(idx + 1) : path;
}

const TYPE_TAG: Record<string, string> = { memdump: 'DMP', pcap: 'PCAP' };

/** A short label for a file: its extension, else the last part of its type, else `BIN`. */
export function artifactTag(name: string, type: string | null): string {
	const base = fileName(name);
	const dot = base.lastIndexOf('.');
	if (dot > 0 && base.length - dot - 1 <= 4) return base.slice(dot + 1).toUpperCase();
	if (type) {
		if (TYPE_TAG[type]) return TYPE_TAG[type];
		const sub = type.slice(type.lastIndexOf('/') + 1);
		if (sub && sub.length <= 4 && sub !== 'unknown') return sub.toUpperCase();
	}
	return 'BIN';
}

/** The first edge into an artifact: where it came from and which plugin made it. */
interface ParentEdge {
	id: number;
	name: string | null;
	plugin: string | null;
}

/**
 * Build the view of one artifact of a run's tree. Without `artifact:download`
 * the content link is withheld, so nothing offers a download or preview.
 */
export function fromTaskArtifact(a: TaskArtifact, parent?: ParentEdge): ArtifactView {
	return {
		id: a.id,
		path: a.name,
		name: fileName(a.name),
		type: a.artifact_type,
		tag: artifactTag(a.name, a.artifact_type),
		sizeBytes: a.size_bytes,
		url: auth.can('artifact:download') ? (a.content_url ?? null) : null,
		sha256: a.sha256,
		group: groupOf(a.relation),
		relation: a.relation,
		producedBy: parent?.plugin ?? null,
		parentId: parent?.id ?? null,
		parentName: parent?.name ?? null,
		state: a.state,
		dropReason: a.drop_reason,
		canceledBy: a.canceled_by,
		artifactRule: a.artifact_rule,
		verdict: a.verdict ?? null,
		analyze: a.analyze,
		format: a.mime === 'application/json' ? 'json' : 'bytes',
		identification: a.identification ?? null
	};
}

/** Build the view of a file a plugin report links to. */
export function fromArtifactLink(l: ArtifactLink, producedBy: string | null = null): ArtifactView {
	return {
		id: l.artifact_id,
		path: l.result_name,
		name: fileName(l.result_name),
		type: null,
		tag: artifactTag(l.result_name, null),
		sizeBytes: l.size_bytes,
		url: l.url,
		sha256: null,
		group: l.analyze ? 'file' : 'output',
		relation: null,
		producedBy,
		parentId: null,
		parentName: null,
		state: null,
		dropReason: null,
		canceledBy: null,
		artifactRule: null,
		verdict: null,
		analyze: l.analyze,
		format: l.format,
		identification: null
	};
}

/** The link the preview dialog takes, or null when the file has no content to fetch. */
export function toPreviewLink(v: ArtifactView): ArtifactLink | null {
	if (!v.url) return null;
	return {
		result_name: v.path,
		format: v.format,
		size_bytes: v.sizeBytes,
		url: v.url,
		artifact_id: v.id,
		analyze: v.analyze
	};
}

/**
 * The files the Artifacts tab lists: every artifact of a run except the
 * submitted sample and the behaviour telemetry, ordered by group (files,
 * captures, outputs) and then by id.
 */
export function taskArtifactViews(tree: TaskTree): ArtifactView[] {
	return runArtifactViews(tree, (v) => v.relation !== 'telemetry');
}

/**
 * The run's behaviour telemetry (ETW recordings, API logs, normalised
 * events), listed with its logs rather than its files.
 */
export function taskTelemetryViews(tree: TaskTree): ArtifactView[] {
	return runArtifactViews(tree, (v) => v.relation === 'telemetry');
}

/**
 * The views of a run's artifacts that `keep` accepts, the submitted sample
 * aside, ordered by group and then by id.
 *
 * The producing plugin and parent come from each artifact's first parent
 * edge; the API returns edges by creation time.
 */
function runArtifactViews(tree: TaskTree, keep: (v: ArtifactView) => boolean): ArtifactView[] {
	const names = new Map<number, string>();
	for (const a of tree.artifacts) names.set(a.id, fileName(a.name));

	const firstEdge = new Map<number, ParentEdge>();
	for (const e of tree.edges) {
		if (firstEdge.has(e.child_artifact_id)) continue;
		firstEdge.set(e.child_artifact_id, {
			id: e.parent_artifact_id,
			name: names.get(e.parent_artifact_id) ?? null,
			plugin: e.source_plugin
		});
	}

	const views: ArtifactView[] = [];
	for (const a of tree.artifacts) {
		if (a.id === tree.root_artifact_id) continue;
		const v = fromTaskArtifact(a, firstEdge.get(a.id));
		if (v.group && keep(v)) views.push(v);
	}
	return views.sort(
		(x, y) => GROUP_ORDER.indexOf(x.group!) - GROUP_ORDER.indexOf(y.group!) || x.id - y.id
	);
}
