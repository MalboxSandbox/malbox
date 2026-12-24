import type { DetailRow, DetailSection } from './item.ts';
import { plural } from './item.ts';
import { epoch, timeText, type RunInfo } from './run.ts';

/** When one collector saw something, and how often. */
export interface Seen {
	report: string;
	by: string;
	time: string | null;
	count: number;
}

/** Adds a sighting, joined with the collector's earlier ones. */
export function addSeen(list: Seen[], seen: Seen): void {
	const known = list.find((s) => s.report === seen.report);
	if (!known) {
		list.push({ ...seen });
		return;
	}
	known.count += seen.count;
	const [a, b] = [epoch(known.time), epoch(seen.time)];
	if (b !== null && (a === null || b < a)) known.time = seen.time;
}

/** The first sighting in seconds of the run, with its full time. */
export function firstSeen(
	list: Seen[],
	run: RunInfo
): { seconds: number | null; time: string | null } {
	let first: { seconds: number | null; time: string | null } = { seconds: null, time: null };
	for (const s of list) {
		const seconds = run.seconds(s.report, s.time);
		if (seconds !== null && (first.seconds === null || seconds < first.seconds)) {
			first = { seconds, time: s.time };
		}
	}
	return first;
}

/** The `Seen by` section: each collector with how often and when. */
export function seenBy(list: Seen[], run: RunInfo, one: string, many?: string): DetailSection {
	return {
		label: 'Seen by',
		type: 'rows',
		rows: list.map((s): DetailRow => {
			const { end } = timeText(run.seconds(s.report, s.time), s.time);
			return { tag: true, name: s.by, note: plural(s.count, one, many), end };
		})
	};
}
