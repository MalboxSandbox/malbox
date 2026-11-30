import { previewKind } from '../artifact';
import type { ContextPayload } from '#lib/components/context-menu/types.ts';
import type { ArtifactView } from '#lib/artifacts/view.ts';

/** True when the preview dialog can show the file. */
export function canPreview(a: ArtifactView): boolean {
	return !!a.url && previewKind(a.path, a.format) !== 'none';
}

/** True when the file can be downloaded (skipped files keep no content). */
export function canDownload(a: ArtifactView): boolean {
	return !!a.url && a.state !== 'dropped';
}

/** The right-click menu payload for an artifact (preview, download, rescan, cancel). */
export function artifactMenu(
	a: ArtifactView,
	opts: { taskId?: number; onpreview?: (a: ArtifactView) => void } = {}
): ContextPayload {
	const { taskId, onpreview } = opts;
	return {
		type: 'artifact',
		value: a.name,
		metadata: {
			taskId,
			artifactId: a.id,
			state: a.state ?? undefined,
			analyze: a.analyze,
			downloadUrl: canDownload(a) ? a.url! : undefined,
			onPreview: onpreview && canPreview(a) ? () => onpreview(a) : undefined
		}
	};
}
