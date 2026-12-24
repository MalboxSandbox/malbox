import { parseTime, type ProcessGraph, type ProcessNode } from '#lib/report/processes.ts';
import { clock, type Actor } from './item.ts';

/** One report's process tree. `key` is the report's `pluginKey`. */
export interface RunTree {
	key: string;
	graph: ProcessGraph;
}

export interface RunProcess extends Actor {
	path: string | null;
	command: string | null;
	/** Who started or acted on it, and how; null for the first of a tree. */
	from: { pid: string; injected: boolean; verb: string } | null;
	/** Seconds in its own tree's time. */
	time: number | null;
}

/** A finding whose time is known both as a date and in its tree's time. */
export interface TimeMatch {
	pid: string | null;
	/** What the tree calls it: a host or a rule. */
	name: string;
	time: string;
}

/**
 * Who did what in a run, and when. Several collectors can watch one run, each
 * with its own clock and process tree; here they share one list of processes,
 * and times count from the start of the sample's process in each of them.
 */
export class RunInfo {
	readonly processes = new Map<string, RunProcess>();
	/** PIDs of the sample's process and what it started; empty when it is unknown. */
	readonly sample = new Set<string>();
	#trees: RunTree[];
	#sampleTime = new Map<string, number>();
	#origins = new Map<string, number>();

	constructor(trees: RunTree[], sampleName: string | null) {
		this.#trees = trees;
		for (const { key, graph } of trees) {
			const root = sampleNode(graph, sampleName);
			if (root?.pid) {
				this.sample.add(root.pid);
				if (root.time !== null) this.#sampleTime.set(key, root.time);
			}
			for (const n of graph.nodes) {
				if (n.kind === 'net' || n.pid === null) continue;
				const incoming = graph.edges.filter((e) => e.to === n.id);
				const edge =
					incoming.find((e) => e.action === null) ?? incoming.find((e) => e.action === 'inject');
				const parent = edge && graph.nodes.find((x) => x.id === edge.from);
				const from = parent?.pid
					? { pid: parent.pid, injected: edge!.action === 'inject', verb: edge!.verb }
					: null;
				const known = this.processes.get(n.pid);
				if (known) {
					known.path ??= n.path;
					known.command ??= n.command;
					// A real start says more than an injection seen by another collector.
					if (from && (!known.from || (known.from.injected && !from.injected))) known.from = from;
					continue;
				}
				this.processes.set(n.pid, {
					pid: n.pid,
					name: n.name,
					shape: { kind: n.kind, outside: n.outside, severity: null },
					path: n.path,
					command: n.command,
					from,
					time: n.time
				});
			}
		}
		for (let grew = true; grew; ) {
			grew = false;
			for (const p of this.processes.values()) {
				if (this.sample.has(p.pid) || !p.from || p.from.injected || !this.sample.has(p.from.pid))
					continue;
				this.sample.add(p.pid);
				grew = true;
			}
		}
		// A process the sample is, or started, is never drawn as somebody else's.
		for (const p of this.processes.values())
			p.shape = { ...p.shape, outside: this.sample.size > 0 && !this.sample.has(p.pid) };
	}

	/** Whether `pid` counts as the sample; everything does when the sample is unknown. */
	isSample(pid: string | null): boolean {
		return this.sample.size === 0 || (pid !== null && this.sample.has(pid));
	}

	/** The process a row names by PID and image path. */
	actor(pid: string | null, image: string | null): Actor {
		const known = pid === null ? undefined : this.processes.get(pid);
		const name = known?.name ?? image?.split(/[\\/]/).pop();
		return {
			pid: pid ?? '',
			name: name || 'Unknown process',
			shape: known?.shape ?? { kind: 'sys', outside: !this.isSample(pid), severity: null }
		};
	}

	/**
	 * Sets when the sample started in report `key`, as a date: from anything the
	 * report times both ways, else its earliest `time`.
	 */
	align(key: string, matches: TimeMatch[], times: string[]): void {
		const tree = this.#trees.find((t) => t.key === key)?.graph;
		const start = this.#sampleTime.get(key);
		if (tree && start !== undefined) {
			const offsets: number[] = [];
			for (const m of matches) {
				const at = epoch(m.time);
				if (at === null) continue;
				const from = tree.nodes.find((n) => n.pid !== null && n.pid === m.pid);
				for (const e of tree.edges) {
					if (!from || e.from !== from.id || e.time === null) continue;
					const to = tree.nodes.find((n) => n.id === e.to);
					const named = to?.kind === 'net' ? to.name.replace(/:\d+$/, '') : e.verb;
					if (named.toLowerCase() === m.name.toLowerCase()) offsets.push(at - e.time);
				}
			}
			if (offsets.length) {
				offsets.sort((a, b) => a - b);
				this.#origins.set(key, offsets[Math.floor(offsets.length / 2)] + start);
				return;
			}
		}
		const known = times.map(epoch).filter((t) => t !== null);
		if (known.length)
			this.#origins.set(
				key,
				known.reduce((a, b) => Math.min(a, b))
			);
	}

	/** Seconds into the run of a date in report `key`. */
	seconds(key: string, time: string | null): number | null {
		const at = epoch(time);
		const origin = this.#origins.get(key);
		return at === null || origin === undefined ? null : Math.max(0, at - origin);
	}
}

/** A time as rows show it, and in full as its tooltip. */
export function timeText(
	seconds: number | null,
	time: string | null
): { end: string; endTitle?: string } {
	const at = epoch(time);
	return {
		end: seconds === null ? '' : clock(seconds),
		...(at !== null && {
			endTitle: new Date(at * 1000).toISOString().replace('T', ' ').replace('Z', ' UTC')
		})
	};
}

export function epoch(time: string | null): number | null {
	const t = parseTime(time);
	return t?.epoch ? t.seconds : null;
}

/** The sample's own process: by name (a sample runs under a name with an extension), else the only root. */
function sampleNode(graph: ProcessGraph, sampleName: string | null): ProcessNode | null {
	const marked = graph.nodes.find((n) => n.sample);
	if (marked) return marked;
	const wanted = sampleName?.toLowerCase();
	const named =
		wanted && graph.nodes.find((n) => n.kind !== 'net' && n.name.toLowerCase().startsWith(wanted));
	if (named) return named;
	const reached = new Set(graph.edges.map((e) => e.to));
	const roots = graph.nodes.filter((n) => n.kind !== 'net' && !reached.has(n.id));
	return roots.length === 1 ? roots[0] : null;
}
