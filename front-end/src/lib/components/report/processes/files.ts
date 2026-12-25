import type { ArtifactLink } from '#lib/api/types.ts';
import { fileName } from '#lib/artifacts/view.ts';
import type { ProcessNode } from '#lib/report/processes.ts';
import { resolveArtifact } from '../artifact.ts';

/** Files of the report that belong to one process or destination. */
export interface ProcessFiles {
	/** A dump of its memory. */
	dump: ArtifactLink | null;
	/** The run's packet capture, for a destination. */
	capture: ArtifactLink | null;
	/** The program itself, when the plugin kept it. */
	binary: ArtifactLink | null;
	/** What it wrote; `link` is null for a file the plugin did not keep. */
	written: { path: string; name: string; link: ArtifactLink | null }[];
}

const DUMP = /\.(dmp|mdmp|dump|core)$/i;
const CAPTURE = /\.(pcap|pcapng|cap)$/i;

function names(artifact: ArtifactLink, pid: string): boolean {
	return artifact.result_name.split(/\D+/).includes(pid);
}

/** Monitors report the folders a process opened too: those that hold another entry are left out. */
function withoutFolders(paths: string[]): string[] {
	const folders = new Set<string>();
	for (const path of paths) {
		for (const { index } of path.matchAll(/[\\/]/g))
			folders.add(path.slice(0, index).toLowerCase());
	}
	return paths.filter((path) => !/[\\/]$/.test(path) && !folders.has(path.toLowerCase()));
}

/**
 * Picks out of the plugin's files the ones about `node`: dumps are matched by
 * the PID in their name, the program by its file name. Anything ambiguous is
 * left out.
 */
export function processFiles(node: ProcessNode, artifacts: ArtifactLink[]): ProcessFiles {
	const captures = artifacts.filter((a) => CAPTURE.test(a.result_name));
	const { pid } = node;
	// A system program is the machine's own; a file of the same name is something else.
	const binaries =
		node.kind === 'app'
			? artifacts.filter((a) => a.result_name.toLowerCase() === node.name.toLowerCase())
			: [];
	return {
		dump:
			pid === null
				? null
				: (artifacts.find((a) => DUMP.test(a.result_name) && names(a, pid)) ?? null),
		capture: node.kind === 'net' && captures.length === 1 ? captures[0] : null,
		binary: binaries.length === 1 ? binaries[0] : null,
		written: withoutFolders(node.files).map((path) => ({
			path,
			name: fileName(path),
			link: resolveArtifact(path, artifacts)
		}))
	};
}
