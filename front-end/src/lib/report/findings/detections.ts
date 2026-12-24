import { relatedSamplesHref } from '#lib/search/query.ts';
import { tacticOf } from '#lib/report/tactics.ts';
import { ICONS } from './icons.ts';
import {
	clock,
	plural,
	unique,
	type DetailRow,
	type DetailSection,
	type Details,
	type FindingItem,
	type FindingSet,
	type Part,
	type PatternMatch,
	type Segment,
	type Target,
	type Tone,
	pathKey
} from './item.ts';
import { epoch, timeText, type RunInfo } from './run.ts';
import { extras, number, text, type FindingTable, type TableRow } from './tables.ts';

/**
 * Detections: what rules matched, whichever engine ran them and whether they
 * matched a file (YARA) or something a process did (Sigma, sequences).
 */

interface Level {
	label: string;
	tone: Tone;
	rank: number;
}

const LEVELS: [RegExp, Omit<Level, 'label'>][] = [
	[/^critical$/i, { tone: 'hit', rank: 0 }],
	[/^(high|malicious|1)$/i, { tone: 'hit', rank: 1 }],
	[/^(medium|suspicious|2)$/i, { tone: 'warn', rank: 2 }],
	[/^(low|3)$/i, { tone: 'quiet', rank: 3 }],
	[/^info(rmational)?$/i, { tone: 'quiet', rank: 5 }]
];

/** The engine's own level; a rule with only a score keeps that, with no level made up for it. */
export function level(raw: string | null, score: number | null): Level {
	const known = raw === null ? undefined : LEVELS.find(([re]) => re.test(raw))?.[1];
	if (raw !== null) {
		const label = sentence(raw.toLowerCase());
		return { label, ...(known ?? { tone: 'quiet', rank: 4 }) };
	}
	// The YARA plugin's own line: 75 and up is malicious, less is suspicious.
	if (score !== null)
		return { label: '', tone: score >= 75 ? 'hit' : 'warn', rank: score >= 75 ? 1 : 2 };
	return { label: '', tone: 'quiet', rank: 4 };
}

function sentence(s: string): string {
	return s.charAt(0).toUpperCase() + s.slice(1);
}

function engineOf(table: FindingTable, row: TableRow): string {
	const named = text(row, 'source', 'engine');
	if (named) return sentence(named);
	const yara = ['namespace', 'patterns', 'hits'].some((k) =>
		table.columns.some((c) => c.key === k)
	);
	return yara ? 'YARA' : table.seenBy;
}

function engineIcon(engine: string): string {
	if (/yara/i.test(engine)) return ICONS.yara;
	if (/suricata|snort|zeek/i.test(engine)) return ICONS.globe;
	if (/behaviou?r/i.test(engine)) return ICONS.behaviour;
	return ICONS.alert;
}

interface Detection {
	id: string;
	rule: string;
	about: string | null;
	level: Level;
	score: number | null;
	engine: string;
	pid: string | null;
	report: string;
	by: string;
	time: string | null;
	count: number;
	techniques: string[];
	matches: PatternMatch[];
	meta: [string, string][];
	reference: string | null;
}

/** What a detection matched on, when exactly one row of its report fits. */
export interface Evidence {
	icon: string;
	name: string;
	sub: string;
	target: Target;
	where: string;
}

/** What the rest of the tab knows about a detection's process. */
export interface DetectionContext {
	run: RunInfo;
	evidence: (report: string, pid: string, time: string) => Evidence | null;
	/** What else the process did, as links to those components. */
	activity: (pid: string) => DetailRow[];
}

const KNOWN = [
	'rule',
	'signature',
	'level',
	'severity',
	'score',
	'source',
	'engine',
	'pid',
	'image',
	'first_seen',
	'time',
	'ts',
	'count',
	'attack',
	'mitre',
	'description',
	'reference',
	'tags'
];

function bytesOf(hex: string | null): number[] | null {
	const digits = hex?.replace(/…$/, '');
	if (!digits || !/^([0-9a-f]{2})+$/i.test(digits)) return null;
	return digits.match(/../g)!.map((b) => parseInt(b, 16));
}

/** The strings a rule matched: one per pattern, at its first place. */
function patternMatches(rule: string, report: string, tables: FindingTable[]): PatternMatch[] {
	const rows = (kind: FindingTable['kind']) =>
		tables
			.filter((t) => t.kind === kind && t.report === report)
			.flatMap((t) => t.rows)
			.filter((r) => text(r, 'rule') === rule);
	const counts = new Map(
		rows('patterns').map((r) => [text(r, 'pattern') ?? '', number(r, 'count') ?? 0])
	);
	const out = new Map<string, PatternMatch>();
	const totals = new Map<string, number>();
	for (const r of rows('matches')) {
		const id = text(r, 'pattern') ?? '';
		totals.set(id, (totals.get(id) ?? 0) + 1);
		if (out.has(id)) continue;
		const key = text(r, 'xor_key');
		const encoding = text(r, 'encoding');
		out.set(id, {
			id,
			text: text(r, 'preview') ?? '',
			encoding: key ? `XOR ${key}` : encoding && /utf-?16/i.test(encoding) ? 'Wide' : null,
			count: 1,
			offset: number(r, 'offset'),
			bytes: bytesOf(text(r, 'data_hex'))
		});
	}
	for (const [id] of counts) {
		if (!out.has(id))
			out.set(id, { id, text: '', encoding: null, count: 1, offset: null, bytes: null });
	}
	return [...out.values()].map((m) => ({
		...m,
		count: counts.get(m.id) || (totals.get(m.id) ?? 1)
	}));
}

function read(tables: FindingTable[]): Detection[] {
	const out: Detection[] = [];
	for (const table of tables) {
		if (table.kind !== 'detections') continue;
		for (const row of table.rows) {
			const rule = text(row, 'rule');
			if (!rule) continue;
			const score = number(row, 'score');
			const metadata = tables
				.filter((t) => t.kind === 'metadata' && t.report === table.report)
				.flatMap((t) => t.rows)
				.filter((r) => text(r, 'rule') === rule)
				.map((r): [string, string] => [sentence(text(r, 'key') ?? ''), text(r, 'value') ?? ''])
				// The table's own columns already say these.
				.filter(
					([k]) =>
						!['score', 'description', 'author', 'date', 'reference'].includes(k.toLowerCase())
				);
			const matches = patternMatches(rule, table.report, tables);
			const reference = text(row, 'reference');
			const linked = reference !== null && /^https?:\/\/\S+$/i.test(reference);
			const tags = text(row, 'tags');
			out.push({
				id: `${table.report}|${out.length}|${rule}`,
				rule,
				about: text(row, 'description'),
				level: level(text(row, 'level', 'severity'), score),
				score,
				engine: engineOf(table, row),
				pid: text(row, 'pid'),
				report: table.report,
				by: table.seenBy,
				time: text(row, 'first_seen', 'time', 'ts'),
				count: number(row, 'count') ?? 1,
				techniques: (text(row, 'attack', 'mitre') ?? '').match(/T\d{4}(\.\d{3})?/g) ?? [],
				matches,
				meta: [
					...(score === null ? [] : [['Score', String(score)] as [string, string]]),
					...(tags ? [['Tags', tags] as [string, string]] : []),
					...extras(table, row, matches.length ? [...KNOWN, 'patterns', 'hits'] : KNOWN),
					...(reference && !linked ? [['Reference', reference] as [string, string]] : []),
					...metadata
				],
				reference: linked ? reference : null
			});
		}
	}
	return out;
}

/** The processes from the sample down to `pid`, as folders of the tree. */
function placeOf(pid: string, run: RunInfo, parts: Map<string, Part>): Segment[] {
	const chain: string[] = [];
	for (let at: string | undefined = pid; at !== undefined && !chain.includes(at); ) {
		chain.unshift(at);
		at = run.processes.get(at)?.from?.pid;
	}
	const path: Segment[] = [];
	for (const p of chain) {
		const actor = run.actor(p, null);
		path.push({ key: p, label: actor.name });
		parts.set(pathKey(path), {
			shape: actor.shape,
			note: p,
			...(run.processes.get(p)?.from?.injected && { tag: 'Injected' })
		});
	}
	return path;
}

export function detections(tables: FindingTable[], context: DetectionContext): FindingSet | null {
	const list = read(tables);
	if (list.length === 0) return null;
	const { run } = context;
	const parts = new Map<string, Part>();
	const byId = new Map(list.map((d) => [d.id, d]));
	// Two rows of one rule are one detection in two places, unless they are in the same one.
	const sameRule = (d: Detection) => list.filter((x) => x.rule === d.rule && x.engine === d.engine);
	const scored = list.some((d) => d.score !== null) && !list.some((d) => d.level.label);
	const informational = (d: Detection) => d.level.rank === 5;
	const foldInfo = list.some(informational) && !list.every(informational);

	const items = list.map((d): FindingItem => {
		const actor = d.pid === null ? null : run.actor(d.pid, null);
		const seconds = run.seconds(d.report, d.time);
		const offset = d.matches.map((m) => m.offset).filter((o) => o !== null);
		const first = offset.length ? Math.min(...offset) : null;
		const places = sameRule(d);
		return {
			id: d.id,
			name: d.rule,
			path: d.pid === null ? [] : placeOf(d.pid, run, parts),
			icon: engineIcon(d.engine),
			tone: d.level.tone,
			reason: [d.level.label, d.engine].filter(Boolean).join(' · '),
			about: d.about ?? undefined,
			cells: {
				level: {
					head: scored ? String(d.score ?? '–') : d.level.label || '–',
					faint: true
				},
				place:
					places.length > 1
						? { head: plural(places.length, 'place') }
						: { head: actor?.name ?? 'The sample', note: d.pid ?? undefined },
				engine: { head: d.engine, faint: true }
			},
			...(seconds !== null
				? timeText(seconds, d.time)
				: { end: first === null ? '' : `0x${first.toString(16)}` }),
			at: seconds ?? first ?? Number.MAX_SAFE_INTEGER,
			rank: d.level.rank * 1000 - (d.score ?? 0),
			kinds: [d.engine],
			// Every place is in the tree, so no other process needs a fold of its own.
			scope: 'sample',
			...(foldInfo && informational(d) && { cause: 'Informational', folded: true }),
			same: `${d.engine}|${d.rule}`,
			copy: [
				d.level.label || (d.score === null ? '' : `Score ${d.score}`),
				d.rule,
				d.engine,
				[actor?.name, d.pid, seconds === null ? null : clock(seconds)].filter(Boolean).join(' '),
				d.techniques.join(' ')
			].join('\t'),
			text: [
				d.rule,
				d.about,
				d.level.label,
				d.engine,
				d.by,
				actor?.name,
				d.pid,
				...d.techniques,
				...d.meta.flat(),
				...d.matches.map((m) => `${m.id} ${m.text}`)
			]
				.join(' ')
				.toLowerCase(),
			sort: {
				name: d.rule.toLowerCase(),
				level: d.level.rank * 1000 - (d.score ?? 0),
				place: actor?.name.toLowerCase() ?? '',
				engine: d.engine.toLowerCase(),
				end: seconds ?? first ?? 0
			}
		};
	});

	const details = (item: FindingItem): Details => {
		const d = byId.get(item.id)!;
		const evidence = d.pid && d.time ? context.evidence(d.report, d.pid, d.time) : null;
		const places = sameRule(d);
		const place = (x: Detection): DetailRow => {
			const actor = run.actor(x.pid, null);
			const process = x.pid === null ? undefined : run.processes.get(x.pid);
			const from = process?.from;
			const parent = from && run.actor(from.pid, null).name;
			return {
				shape: actor.shape,
				name: actor.name,
				note: actor.pid,
				end: timeText(run.seconds(x.report, x.time), x.time).end,
				...(from && {
					sub: `${from.verb} by ${run.sample.has(from.pid) ? 'the sample' : `${parent} ${from.pid}`}`
				}),
				...(places.length > 1 && { pick: x.id, on: x.id === d.id })
			};
		};
		const activity = d.pid ? context.activity(d.pid) : [];
		const sections: (DetailSection | false)[] = [
			d.matches.length > 0 && { label: 'Matched on', type: 'matches', matches: d.matches },
			evidence !== null && {
				label: 'Matched on',
				type: 'rows',
				rows: [{ icon: evidence.icon, name: evidence.name, sub: evidence.sub }]
			},
			d.pid !== null && {
				label: places.length > 1 ? `Found in ${places.length} places` : 'Found in',
				type: 'rows',
				rows: places.map(place)
			},
			activity.length > 0 && { label: 'Same process', type: 'rows', rows: activity },
			d.techniques.length > 0 && {
				label: 'ATT&CK',
				type: 'rows',
				rows: unique(d.techniques).map((id) => ({
					name: id,
					sub: tacticOf(id),
					href: `https://attack.mitre.org/techniques/${id.replace('.', '/')}/`
				}))
			},
			(d.meta.length > 0 || d.reference !== null) && {
				label: 'Rule',
				type: 'pairs',
				pairs: d.meta,
				...(d.reference && { href: d.reference })
			},
			{
				label: 'Source',
				type: 'rows',
				rows: [
					{
						tag: true,
						name: d.by,
						...(d.count > 1 && { note: plural(d.count, 'match', 'matches') })
					}
				]
			}
		];
		return {
			title: d.rule,
			sub: [d.level.label, d.engine].filter(Boolean).join(' · '),
			about: d.about ?? undefined,
			icon: item.icon,
			tone: item.tone,
			actions: [
				...(evidence
					? [{ id: 'show', label: `Show in ${evidence.where}`, icon: '', target: evidence.target }]
					: []),
				{ id: 'copy', label: 'Copy', icon: ICONS.copy, small: !!evidence, copy: item.copy },
				...(d.engine === 'YARA'
					? [
							{
								id: 'related',
								label: 'Find in other samples',
								icon: ICONS.search,
								small: true,
								href: relatedSamplesHref('detection.yara_rule', d.rule)
							}
						]
					: [])
			],
			sections: sections.filter((s) => s !== false)
		};
	};

	const spread = items.some((i) => i.path.length > 0);
	const engines = unique(list.map((d) => d.engine));
	const timed = list.some((d) => epoch(d.time) !== null);

	return {
		id: 'detections',
		title: 'Detections',
		items,
		parts,
		views: spread ? ['tree', 'list'] : ['list'],
		flat: false,
		ranked: true,
		nameLabel: { tree: 'Found in', list: 'Rule' },
		nameWidth: { tree: 'minmax(0,1fr)', list: 'minmax(0,1.35fr)' },
		columns: [
			{ id: 'level', label: scored ? 'Score' : 'Level', width: '64px', wide: true },
			...(spread
				? [{ id: 'place', label: 'Found in', width: 'minmax(0,1fr)', view: 'list' as const }]
				: []),
			...(engines.length > 1
				? [
						{
							id: 'engine',
							label: 'Engine',
							width: '96px',
							view: 'list' as const,
							roomy: true,
							wide: true
						}
					]
				: [])
		],
		endLabel: timed ? 'Time' : items.some((i) => i.end) ? 'Offset' : '',
		endWidth: 64,
		kinds:
			list.length > 5 && engines.length > 1
				? engines.map((id) => ({ id, label: id, icon: engineIcon(id) }))
				: [],
		searchable: list.length > 5,
		others: false,
		count: (shown) => {
			const once = unique(shown.map((i) => i.same));
			const top = shown.map((i) => byId.get(i.id)!.level).sort((a, b) => a.rank - b.rank)[0];
			const tops = shown.filter((i) => byId.get(i.id)!.level.rank === top?.rank);
			const worst = top?.label
				? `, ${unique(tops.map((i) => i.same)).length} ${top.label.toLowerCase()}`
				: '';
			return `${plural(once.length, 'match', 'matches')}${worst}`;
		},
		details
	};
}
