import type { TreeNode } from '#lib/api/types.ts';
import { detectIndicator } from '#lib/search/query.ts';
import { tacticOf } from './tactics.ts';

/**
 * A process tree block as the Processes view shows it: processes and the
 * network destinations they reached, who started or acted on whom, and what
 * each one did. Built from what the tree says and nothing else, so a plugin
 * that reports little gets a small graph rather than guesses.
 *
 * The labels follow the documented process tree style: `name (PID n) [tag]`
 * is a process, a leaf without a PID (`credential dump -> lsass.exe (PID 680)`)
 * is something its parent did.
 */

/** What a finding is about; picks its icon. */
export type FindingKind =
	| 'cred'
	| 'inject'
	| 'persist'
	| 'c2'
	| 'download'
	| 'exfil'
	| 'hidden'
	| 'packed'
	| 'discover'
	| 'drop'
	| 'impact'
	| 'other';

export type ProcessSeverity = 'malicious' | 'suspicious';

export interface ProcessFinding {
	kind: FindingKind;
	severity: ProcessSeverity | null;
	label: string;
	/** What it was done to, when that is not a node of its own. */
	target: string | null;
	technique: string | null;
}

export interface ProcessFact {
	label: string;
	value: string;
}

export interface ProcessNode {
	id: string;
	/** `app` for a program, `shell` for an interpreter, `sys` for a system program, `net` for a destination. */
	kind: 'app' | 'shell' | 'sys' | 'net';
	name: string;
	pid: string | null;
	/** The submitted sample itself. */
	sample: boolean;
	/** Not started by the sample: it was running already, or came from elsewhere. */
	outside: boolean;
	/** The severity the plugin gave the process. */
	verdict: ProcessSeverity | null;
	/** The worst of `verdict` and the findings; colours the node. */
	severity: ProcessSeverity | null;
	/** Worst first. */
	findings: ProcessFinding[];
	/** Tags of the label that are not findings. */
	tags: string[];
	/** Seconds into the run when it was first seen; null when unknown. */
	time: number | null;
	/** When it ended: seconds, `running` for one that never did, null when unknown. */
	ended: number | 'running' | null;
	command: string | null;
	path: string | null;
	sha256: string | null;
	user: string | null;
	integrity: string | null;
	/** The parent the plugin named when that parent is not in the tree. */
	parent: { name: string; pid: string | null } | null;
	/** Protocol of a destination. */
	protocol: string | null;
	/** How a process reached a destination that is no finding: `DNS lookup`, `Connection`. */
	contact: string | null;
	/** Result names of files it wrote. */
	files: string[];
	/** Everything else the plugin said about it. */
	facts: ProcessFact[];
	/** Facts the plugin grouped (`meta.memory = {…}`), by group title. */
	factGroups: { title: string; facts: ProcessFact[] }[];
	/** Nothing of note: no finding, not part of an action, and neither is anything it started. */
	quiet: boolean;
}

export interface ProcessEdge {
	from: string;
	to: string;
	/** Null when `from` started `to`; otherwise what `from` did to it. */
	action: FindingKind | null;
	/** The action in words, `Started` for a start. */
	verb: string;
	severity: ProcessSeverity | null;
	time: number | null;
}

/** One step of the run, for the replay. */
export interface ProcessEvent {
	time: number;
	node: string;
	label: string;
	severity: ProcessSeverity | null;
}

/** What a process did of one kind, as one icon under its name. */
export interface Behaviour {
	kind: FindingKind;
	severity: ProcessSeverity | null;
	/** Every finding of the kind. */
	title: string;
}

/** Whether something done has an icon that says what it was, or at least how bad. */
export function hasIcon(kind: FindingKind, severity: ProcessSeverity | null): boolean {
	return kind !== 'other' || severity !== null;
}

/** One entry per kind of behaviour, with its worst severity. Findings come worst first. */
export function behaviours(findings: ProcessFinding[]): Behaviour[] {
	const kinds = new Map<FindingKind, Behaviour & { labels: Set<string> }>();
	for (const { kind, severity, label } of findings) {
		if (!hasIcon(kind, severity)) continue;
		const same = kinds.get(kind);
		if (same) same.labels.add(label);
		else kinds.set(kind, { kind, severity, title: '', labels: new Set([label]) });
	}
	return [...kinds.values()].map(({ kind, severity, labels }) => ({
		kind,
		severity,
		title: [...labels].join('. ')
	}));
}

export interface ProcessGraph {
	nodes: ProcessNode[];
	edges: ProcessEdge[];
	events: ProcessEvent[];
	/** Seconds of the last event, 0 without any. */
	end: number;
}

export interface ProcessGraphOptions {
	/** File name of the submitted sample, to mark its process. */
	sampleName?: string | null;
	/** Names of ATT&CK techniques by id. */
	techniques?: ReadonlyMap<string, string>;
}

const SEVERITY_RANK: Record<ProcessSeverity, number> = { suspicious: 1, malicious: 2 };

export function severityRank(s: ProcessSeverity | null): number {
	return s ? SEVERITY_RANK[s] : 0;
}

function worst(a: ProcessSeverity | null, b: ProcessSeverity | null): ProcessSeverity | null {
	return severityRank(b) > severityRank(a) ? b : a;
}

export const FINDING_LABELS: Record<FindingKind, string> = {
	cred: 'Credential access',
	inject: 'Process injection',
	persist: 'Persistence',
	c2: 'Command and control',
	download: 'Download',
	exfil: 'Exfiltration',
	hidden: 'Hidden or evasive',
	packed: 'Packed',
	discover: 'Discovery',
	drop: 'File dropped',
	impact: 'Destructive',
	other: 'Other behaviour'
};

// Colour of a finding the plugin gave no severity.
const DEFAULT_SEVERITY: Record<FindingKind, ProcessSeverity | null> = {
	cred: 'malicious',
	inject: 'malicious',
	impact: 'malicious',
	persist: 'suspicious',
	c2: 'suspicious',
	download: 'suspicious',
	exfil: 'suspicious',
	hidden: 'suspicious',
	packed: 'suspicious',
	discover: null,
	drop: null,
	other: null
};

const KIND_WORDS: [RegExp, FindingKind][] = [
	[/inject|hollow/i, 'inject'],
	[/credential|lsass|password|steal/i, 'cred'],
	[/persist|run key|autorun|scheduled task|startup/i, 'persist'],
	[/exfil|upload/i, 'exfil'],
	[/download|fetch/i, 'download'],
	[/beacon|\bc2\b|command and control/i, 'c2'],
	[/pack|obfuscat|\bupx\b/i, 'packed'],
	[/shadow cop|encrypt|ransom|wipe/i, 'impact'],
	[/drop|file written|wrote/i, 'drop'],
	[/hidden|evasi|bypass|masquerad/i, 'hidden'],
	[/discover|enumerat|fingerprint|recon|quer(y|ie)/i, 'discover']
];

function kindFromWords(text: string): FindingKind | null {
	return KIND_WORDS.find(([re]) => re.test(text))?.[1] ?? null;
}

function kindFromTechnique(id: string): FindingKind | null {
	if (/^T1055/.test(id)) return 'inject';
	if (/^T1105/.test(id)) return 'download';
	if (/^T1027/.test(id)) return 'packed';
	switch (tacticOf(id)) {
		case 'Credential Access':
			return 'cred';
		case 'Persistence':
			return 'persist';
		case 'Command and Control':
			return 'c2';
		case 'Exfiltration':
			return 'exfil';
		case 'Discovery':
			return 'discover';
		case 'Impact':
			return 'impact';
		case 'Defense Evasion':
			return 'hidden';
		default:
			// T1053 (scheduled tasks) counts as execution first, but is how samples persist.
			return /^T1053/.test(id) ? 'persist' : null;
	}
}

function readSeverity(v: string | undefined): ProcessSeverity | null {
	if (!v) return null;
	if (/^(malicious|critical|high)$/i.test(v)) return 'malicious';
	if (/^(suspicious|medium)$/i.test(v)) return 'suspicious';
	return null;
}

/** What a script host was told to hide, read off its command line. */
function hiddenBy(command: string | null): string | null {
	if (!command) return null;
	const how = [
		/\s-w(in(dowstyle)?)?\s+(hidden|1)\b/i.test(command) && 'hidden window',
		/\s-e(p|x\w*)\s+(bypass|unrestricted)\b/i.test(command) && 'policy bypass',
		/\s-e(nc?|ncodedcommand)?\s+[a-z0-9+/=]{16,}/i.test(command) && 'encoded command'
	].filter((x) => x !== false);
	return how.length ? sentence(how.join(', ')) : null;
}

const PID = /\(PID\s+(\d+)\)/i;
const LOOKS_LIKE_PROCESS = /\.\w{2,4}(\s|$)|\(PID\s+\d+\)/i;

/** Whether a tree node is a process, as opposed to something its parent did. */
export function isProcessNode(node: TreeNode): boolean {
	if (node.label.includes('->')) return false;
	return LOOKS_LIKE_PROCESS.test(node.label) || !!node.children?.length;
}

export function parseLabel(label: string): { name: string; pid: string | null; tags: string[] } {
	return {
		name: label
			.replace(PID, '')
			.replace(/\[[^\]]*\]/g, '')
			.replace(/\s+/g, ' ')
			.trim(),
		pid: label.match(PID)?.[1] ?? null,
		tags: [...label.matchAll(/\[([^\]]+)\]/g)].map((m) => m[1])
	};
}

/** Seconds of `+2.9s`, `T+8.4s`, `1m 5s`, a number of seconds, or an ISO date (as epoch seconds). */
export function parseTime(
	v: string | null | undefined
): { seconds: number; epoch: boolean } | null {
	const text = v?.trim();
	if (!text) return null;
	const plain = text.match(/^T?\+?\s*(\d+(?:\.\d+)?)\s*(ms|s)?$/i);
	if (plain) {
		const n = Number(plain[1]);
		return { seconds: plain[2]?.toLowerCase() === 'ms' ? n / 1000 : n, epoch: false };
	}
	const parts = text.match(/^T?\+?\s*(?:(\d+)h)?\s*(?:(\d+)m)?\s*(?:(\d+(?:\.\d+)?)s)?$/i);
	if (parts && (parts[1] || parts[2] || parts[3])) {
		const [h, m, s] = [parts[1], parts[2], parts[3]].map((p) => Number(p ?? 0));
		return { seconds: h * 3600 + m * 60 + s, epoch: false };
	}
	if (/^\d{4}-\d{2}-\d{2}/.test(text)) {
		const ms = Date.parse(text);
		if (!Number.isNaN(ms)) return { seconds: ms / 1000, epoch: true };
	}
	return null;
}

/** `+2.9s`, or `+2m 05s` past two minutes. */
export function formatTime(seconds: number): string {
	if (seconds < 120) return `+${seconds.toFixed(1)}s`;
	const whole = Math.round(seconds);
	const pad = (n: number) => String(n).padStart(2, '0');
	const m = Math.floor(whole / 60);
	return m < 60
		? `+${m}m ${pad(whole % 60)}s`
		: `+${Math.floor(m / 60)}h ${pad(m % 60)}m ${pad(whole % 60)}s`;
}

function text(v: unknown): string {
	if (Array.isArray(v)) return v.map(text).join(', ');
	return typeof v === 'object' ? JSON.stringify(v) : String(v);
}

function sentence(s: string): string {
	return s.charAt(0).toUpperCase() + s.slice(1);
}

const FACT_LABELS: Record<string, string> = {
	md5: 'MD5',
	sha1: 'SHA-1',
	api: 'API',
	url: 'URL',
	rwx: 'RWX regions'
};

function factLabel(key: string): string {
	return FACT_LABELS[key.toLowerCase()] ?? sentence(key.replace(/[_-]+/g, ' '));
}

/** Node metadata: known fields are taken out by name, the rest stays as facts. */
class Meta {
	#rest: Map<string, unknown>;

	constructor(meta: unknown) {
		const entries =
			meta !== null && typeof meta === 'object' && !Array.isArray(meta) ? Object.entries(meta) : [];
		this.#rest = new Map(entries.filter(([, v]) => v !== null && v !== undefined && v !== ''));
	}

	take(...keys: string[]): string | null {
		let found: string | null = null;
		for (const key of keys) {
			const v = this.#rest.get(key);
			if (v === undefined) continue;
			this.#rest.delete(key);
			found ??= text(v);
		}
		return found;
	}

	takeList(key: string): string[] {
		const v = this.#rest.get(key);
		if (v === undefined) return [];
		this.#rest.delete(key);
		return Array.isArray(v) ? v.map(text) : [text(v)];
	}

	facts(): Pick<ProcessNode, 'facts' | 'factGroups'> {
		const facts: ProcessFact[] = [];
		const factGroups: ProcessNode['factGroups'] = [];
		for (const [key, v] of this.#rest) {
			if (typeof v === 'object' && v !== null && !Array.isArray(v)) {
				const grouped = Object.entries(v)
					.filter(([, x]) => x !== null && x !== undefined)
					.map(([k, x]) => ({ label: factLabel(k), value: text(x) }));
				if (grouped.length) factGroups.push({ title: factLabel(key), facts: grouped });
			} else {
				facts.push({ label: factLabel(key), value: text(v) });
			}
		}
		return { facts, factGroups };
	}
}

const SHELLS =
	/^(cmd|powershell|pwsh|wscript|cscript|mshta|bash|sh|dash|zsh|fish|ksh|busybox|python[\d.]*|perl|ruby|node|php)(\.exe)?$/i;
const SYSTEM =
	/^(svchost|lsass|services|smss|csrss|wininit|winlogon|explorer|conhost|dllhost|taskhostw?|rundll32|regsvr32|msiexec|schtasks|at|sc|net1?|netsh|reg|regedit|vssadmin|wmic|wmiprvse|bcdedit|wevtutil|whoami|systeminfo|ipconfig|nltest|tasklist|taskkill|certutil|bitsadmin|werfault|spoolsv|runtimebroker|sihost|fontdrvhost|dwm|system|registry|systemd(-\w+)?|init|cron|crond|sshd|sudo|su|curl|wget|chmod|chown|crontab|ps|id|uname|cat|ls|rm|cp|mv)(\.exe)?$/i;
const SYSTEM_DIR =
	/^("|\\\?\?\\)*([a-z]:\\windows\\|%systemroot%|%windir%|\/usr\/|\/bin\/|\/sbin\/|\/lib)/i;

/** The program a command line runs, when it is given with its folder. */
function programPath(command: string | null): string | null {
	const c = command?.trim();
	if (!c) return null;
	const program = c.match(/^"([^"]+)"/)?.[1] ?? c.split(/\s/)[0];
	return /[\\/]/.test(program) ? program : null;
}

function processKind(name: string, path: string | null): ProcessNode['kind'] {
	// A system name from another folder is somebody posing as a system program.
	const elsewhere = path !== null && !SYSTEM_DIR.test(path);
	if (SYSTEM.test(name)) return elsewhere ? 'app' : 'sys';
	return SHELLS.test(name) ? 'shell' : 'app';
}

const DEFAULT_PORTS: Record<string, string> = { http: '80', https: '443', ftp: '21' };

/** The network destination a target names: `host:port`, a URL, a domain or an address. */
export function parseDestination(
	target: string
): { name: string; protocol: string | null; url: string | null } | null {
	const url = target.match(/^([a-z][a-z0-9+.-]*):\/\/(\[[^\]]+\]|[^/:?#\s]+)(?::(\d+))?\S*$/i);
	if (url) {
		const scheme = url[1].toLowerCase();
		const port = url[3] ?? DEFAULT_PORTS[scheme];
		return {
			name: port ? `${url[2]}:${port}` : url[2],
			protocol: scheme.toUpperCase(),
			url: target
		};
	}
	const withPort = target.match(/^(\[[0-9a-f:.]+\]|[^\s:/\\]+):(\d{1,5})$/i);
	const host = withPort ? withPort[1] : target;
	const known = host.startsWith('[') || detectIndicator(host)?.kind.startsWith('network.');
	return known ? { name: target, protocol: null, url: null } : null;
}

// The scheduler shortens a sample's name to this many characters.
const MAX_GUEST_NAME = 100;

/**
 * Whether a process has the name the sample runs under. In the guest a file
 * keeps its name with unusual characters replaced by `_`, and gets the
 * extension of its type when it has another one: `a b.bin` runs as `a_b.bin.exe`.
 */
export function runsAs(process: string, sampleName: string): boolean {
	const name = process.toLowerCase();
	const given = sampleName.toLowerCase();
	const inGuest = given.replace(/[^a-z0-9._-]/gu, '_').slice(0, MAX_GUEST_NAME);
	return [given, inGuest].some(
		(wanted) =>
			wanted !== '' &&
			name.startsWith(wanted) &&
			/^(\.[a-z0-9]{1,5})?$/.test(name.slice(wanted.length))
	);
}

/** Builds the graph of a process-style tree block. */
export function buildProcessGraph(
	trees: TreeNode[],
	{ sampleName = null, techniques }: ProcessGraphOptions = {}
): ProcessGraph {
	const byId = new Map<string, ProcessNode>();
	const byPid = new Map<string, ProcessNode>();
	const edges: ProcessEdge[] = [];
	const events: ProcessEvent[] = [];
	// ISO times are absolute until the whole tree is read.
	const epochNodes = new Set<ProcessNode>();
	const epochEdges = new Set<ProcessEdge>();
	const epochEvents = new Set<ProcessEvent>();
	// Actions on processes wait until every process of the tree is known.
	const actions: { from: ProcessNode; node: TreeNode }[] = [];

	const add = (node: Partial<ProcessNode> & Pick<ProcessNode, 'id' | 'kind' | 'name'>) => {
		let id = node.id;
		for (let n = 2; byId.has(id); n++) id = `${node.id}~${n}`;
		const full: ProcessNode = {
			pid: null,
			sample: false,
			outside: false,
			verdict: null,
			severity: null,
			findings: [],
			tags: [],
			time: null,
			ended: null,
			command: null,
			path: null,
			sha256: null,
			user: null,
			integrity: null,
			parent: null,
			protocol: null,
			contact: null,
			files: [],
			facts: [],
			factGroups: [],
			quiet: false,
			...node,
			id
		};
		byId.set(id, full);
		if (full.pid !== null && !byPid.has(full.pid)) byPid.set(full.pid, full);
		return full;
	};
	const addEdge = (edge: ProcessEdge, epoch: boolean) => {
		const same = edges.find(
			(e) => e.from === edge.from && e.to === edge.to && e.action === edge.action
		);
		if (same) return;
		edges.push(edge);
		if (epoch) epochEdges.add(edge);
	};
	const addEvent = (event: ProcessEvent, epoch: boolean) => {
		events.push(event);
		if (epoch) epochEvents.add(event);
	};
	const techniqueLabel = (id: string, kind: FindingKind) =>
		techniques?.get(id) ?? techniques?.get(id.split('.')[0]) ?? FINDING_LABELS[kind];

	const readProcess = (t: TreeNode, position: string) => {
		const { name, pid, tags } = parseLabel(t.label);
		const meta = new Meta(t.meta);
		const start = parseTime(meta.take('timestamp', 'started', 'start', 'first_seen', 'time'));
		const endedText = meta.take('ended', 'exited', 'end');
		const end = parseTime(endedText);
		const technique = meta.take('technique');
		const verdict = readSeverity(meta.take('severity') ?? undefined);
		const command = meta.take('commandline', 'command_line', 'cmdline', 'command');
		const path = meta.take('path', 'image_path') ?? programPath(command);
		const parentText = meta.take('parent');
		const parent = parentText?.match(/^(.*?)\s*\((?:PID\s+)?(\d+)\)$/i);
		const files = [...meta.takeList('files'), ...meta.takeList('output')];

		const findings: ProcessFinding[] = [];
		const otherTags: string[] = [];
		for (const tag of tags) {
			// `[injected]` is the parent's doing: it becomes the arrow between the two.
			if (/^injected$/i.test(tag)) continue;
			const kind = kindFromWords(tag);
			if (!kind) {
				otherTags.push(sentence(tag.toLowerCase()));
				continue;
			}
			findings.push({
				kind,
				severity: DEFAULT_SEVERITY[kind],
				label: sentence(tag.toLowerCase()),
				target: null,
				technique: null
			});
		}
		if (technique) {
			const hidden = /^T1059/.test(technique) ? hiddenBy(command) : null;
			const kind = hidden ? 'hidden' : (kindFromTechnique(technique) ?? 'other');
			const same = findings.find((f) => f.kind === kind);
			if (same) same.technique = technique;
			else {
				findings.push({
					kind,
					severity: DEFAULT_SEVERITY[kind] ?? verdict,
					label: hidden ?? techniqueLabel(technique, kind),
					target: null,
					technique
				});
			}
		}
		const node = add({
			id: pid ?? `n${position}`,
			kind: processKind(name, path),
			name: name || 'Unknown process',
			pid,
			verdict,
			findings,
			tags: otherTags,
			time: start?.seconds ?? null,
			ended:
				end && end.epoch === !!start?.epoch
					? end.seconds
					: endedText && /running/i.test(endedText)
						? 'running'
						: null,
			command,
			path,
			sha256: meta.take('sha256'),
			user: meta.take('user'),
			integrity: meta.take('integrity'),
			parent: parentText ? { name: parent?.[1] ?? parentText, pid: parent?.[2] ?? null } : null,
			files,
			...meta.facts()
		});
		if (start?.epoch) epochNodes.add(node);
		return { node, epoch: !!start?.epoch };
	};

	const walk = (t: TreeNode, parent: ProcessNode | null, position: string) => {
		const { node, epoch } = readProcess(t, position);
		const injected = parseLabel(t.label).tags.some((tag) => /^injected$/i.test(tag));
		if (parent) {
			if (injected) {
				node.outside = true;
				parent.findings.push({
					kind: 'inject',
					severity: 'malicious',
					label: 'Code injection',
					target: node.name,
					technique: null
				});
			}
			addEdge(
				{
					from: parent.id,
					to: node.id,
					action: injected ? 'inject' : null,
					verb: injected ? 'Injected' : 'Started',
					severity: injected ? 'malicious' : null,
					time: node.time
				},
				epoch
			);
		}
		if (node.time !== null) {
			addEvent(
				{
					time: node.time,
					node: node.id,
					label:
						parent && injected
							? `${parent.name} injected into ${node.name}`
							: parent
								? `${parent.name} started ${node.name}`
								: `${node.name} started`,
					severity: injected ? 'malicious' : node.verdict
				},
				epoch
			);
		}
		(t.children ?? []).forEach((c, i) => {
			if (isProcessNode(c)) walk(c, node, `${position}.${i}`);
			else actions.push({ from: node, node: c });
		});
	};
	trees.forEach((t, i) => walk(t, null, String(i)));

	for (const { from, node: t } of actions) {
		const meta = new Meta(t.meta);
		const at = parseTime(meta.take('timestamp', 'time', 'first_seen'));
		const technique = meta.take('technique');
		const arrow = t.label.indexOf('->');
		const what = (arrow < 0 ? t.label : t.label.slice(0, arrow)).trim();
		const targetText = arrow < 0 ? '' : t.label.slice(arrow + 2).trim();
		const kind = (technique && kindFromTechnique(technique)) || kindFromWords(what) || 'other';
		const severity = readSeverity(meta.take('severity') ?? undefined) ?? DEFAULT_SEVERITY[kind];
		const verb = sentence(what || FINDING_LABELS[kind]);
		from.files.push(...meta.takeList('files'), ...meta.takeList('output'));

		const labelled = parseLabel(targetText);
		const pid = labelled.pid;
		const name = pid ? labelled.name : targetText;
		const destination = pid ? null : parseDestination(targetText);
		let target: ProcessNode | null = null;
		if (pid) {
			target = byPid.get(pid) ?? null;
			if (!target) {
				const time = at?.seconds ?? null;
				target = add({ id: pid, kind: processKind(name, null), name, pid, outside: true, time });
				if (at?.epoch) epochNodes.add(target);
			}
		} else if (destination) {
			target = byId.get(destination.name) ?? null;
			if (!target) {
				const time = at?.seconds ?? null;
				target = add({ id: destination.name, kind: 'net', name: destination.name, time });
				if (at?.epoch) epochNodes.add(target);
			}
			target.protocol ??= meta.take('protocol')?.toUpperCase() ?? destination.protocol;
			target.command ??= destination.url;
			for (const fact of meta.facts().facts) {
				if (!target.facts.some((f) => f.label === fact.label)) target.facts.push(fact);
			}
		}

		// Ordinary contact is no finding: the line to what it reached tells it.
		const plain = !technique && !hasIcon(kind, severity) && target !== null && target !== from;
		if (plain && target!.kind === 'net') target!.contact ??= verb;

		const known = technique && from.findings.find((f) => f.technique === technique && !f.target);
		const finding = { kind, severity, label: verb, target: targetText ? name : null, technique };
		if (known) Object.assign(known, finding);
		else if (!plain) from.findings.push(finding);

		if (target && target !== from) {
			addEdge(
				{
					from: from.id,
					to: target.id,
					action: kind,
					verb,
					severity,
					time: at?.seconds ?? null
				},
				!!at?.epoch
			);
		}
		if (at) {
			addEvent(
				{
					time: at.seconds,
					node: from.id,
					label: `${from.name}: ${what}${targetText ? ` to ${name}` : ''}`,
					severity
				},
				at.epoch
			);
		}
	}

	const nodes = [...byId.values()];

	const sample = sampleName
		? nodes.find((n) => n.kind !== 'net' && runsAs(n.name, sampleName))
		: undefined;

	// ISO times count from the sample's start, as every collector's tree of
	// one run does (see RunInfo), else from the first one; nothing is earlier.
	const epochs = [...epochEvents].map((e) => e.time);
	if (epochs.length) {
		const start =
			sample && epochNodes.has(sample) && sample.time !== null
				? sample.time
				: epochs.reduce((a, b) => Math.min(a, b));
		const shift = (t: number) => Math.max(0, t - start);
		for (const n of epochNodes) {
			if (n.time !== null) n.time = shift(n.time);
			if (typeof n.ended === 'number') n.ended = shift(n.ended);
		}
		for (const e of epochEdges) if (e.time !== null) e.time = shift(e.time);
		for (const e of epochEvents) e.time = shift(e.time);
	}

	// The sample, and with it what was there before it.
	const startedBy = new Map<string, string>();
	for (const e of edges) if (e.action === null) startedBy.set(e.to, e.from);
	if (sample) {
		sample.sample = true;
		const parentOf = new Map(edges.map((e) => [e.to, e.from]));
		for (const [to, from] of startedBy) parentOf.set(to, from);
		for (const n of nodes) {
			if (n.kind === 'net' || n.outside) continue;
			const seen = new Set<string>();
			let at: string | undefined = n.id;
			while (at !== undefined && at !== sample.id && !seen.has(at)) {
				seen.add(at);
				at = parentOf.get(at);
			}
			n.outside = at !== sample.id;
		}
	}

	for (const n of nodes) {
		n.findings.sort((a, b) => severityRank(b.severity) - severityRank(a.severity));
		n.severity = n.findings.reduce((s, f) => worst(s, f.severity), n.verdict);
		n.files = [...new Set(n.files)];
	}

	// Quiet: nothing to say about it or anything it leads to.
	const next = new Map<string, string[]>();
	const inAction = new Set<string>();
	for (const e of edges) {
		const list = next.get(e.from);
		if (list) list.push(e.to);
		else next.set(e.from, [e.to]);
		if (e.action !== null) inAction.add(e.from).add(e.to);
	}
	const loud = (n: ProcessNode) =>
		n.sample || n.findings.length > 0 || n.verdict !== null || inAction.has(n.id);
	const memo = new Map<string, boolean>();
	const leadsToLoud = (id: string): boolean => {
		const known = memo.get(id);
		if (known !== undefined) return known;
		memo.set(id, false); // guards against a cycle
		const out = loud(byId.get(id)!) || (next.get(id) ?? []).some(leadsToLoud);
		memo.set(id, out);
		return out;
	};
	for (const n of nodes) n.quiet = !leadsToLoud(n.id);
	events.sort((a, b) => a.time - b.time);
	return { nodes, edges, events, end: events.at(-1)?.time ?? 0 };
}

/** `6 processes, 4 with findings`. */
export function processCount(graph: ProcessGraph): string {
	const processes = graph.nodes.filter((n) => n.kind !== 'net');
	const noted = processes.filter((n) => n.findings.length > 0).length;
	const total = `${processes.length} ${processes.length === 1 ? 'process' : 'processes'}`;
	return noted > 0 ? `${total}, ${noted} with findings` : total;
}
