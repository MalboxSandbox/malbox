import type { TaskStatus } from './types';

/** Split an ISO-ish timestamp into {date: 'YYYY-MM-DD', time: 'HH:MM'}. */
export function splitDateTime(isoish: string): { date: string; time: string } {
	const d = new Date(isoish);
	if (Number.isNaN(d.getTime())) {
		// Fallback: best-effort split of a `YYYY-MM-DD HH:MM:SS...` string.
		const m = isoish.match(/^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2})/);
		return m ? { date: m[1], time: m[2] } : { date: isoish, time: '' };
	}
	const pad = (n: number) => String(n).padStart(2, '0');
	return {
		date: `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`,
		time: `${pad(d.getHours())}:${pad(d.getMinutes())}`
	};
}

export function taskStatusLabel(status: TaskStatus): string {
	switch (status) {
		case 'pending':
			return 'Pending';
		case 'running':
			return 'Running';
		case 'completed':
			return 'Finished';
		case 'failed':
			return 'Failed';
		case 'canceled':
			return 'Canceled';
	}
}

export function isTerminalStatus(status: TaskStatus): boolean {
	return status === 'completed' || status === 'failed' || status === 'canceled';
}

export function formatBytes(bytes: number): string {
	if (bytes < 1024) return `${bytes} B`;
	if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
	if (bytes < 1024 * 1024 * 1024) return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
	return `${(bytes / 1024 / 1024 / 1024).toFixed(2)} GB`;
}

/** A short human duration (`2m 14s`, `1h 5m`); null for non-positive spans. */
export function formatDuration(ms: number): string | null {
	if (!Number.isFinite(ms) || ms <= 0) return null;
	const sec = Math.floor(ms / 1000);
	const days = Math.floor(sec / 86400);
	const hours = Math.floor((sec % 86400) / 3600);
	const mins = Math.floor((sec % 3600) / 60);
	const secs = sec % 60;
	if (days > 0) return `${days}d ${hours}h`;
	if (hours > 0) return `${hours}h ${mins}m`;
	if (mins > 0) return `${mins}m ${secs}s`;
	return `${secs}s`;
}

/** Longest file name shown in the sidebar (`0a2fe00c0b0f…36358`). */
export const SIDEBAR_NAME_MAX = 18;

/**
 * Shortens a long file name in the middle, keeping its start and its end with
 * the extension (`quarterly_report_fi…_draft_v2.docm`). Names up to `max`
 * characters come back unchanged. Use it wherever a name is listed (24 in
 * pages, `SIDEBAR_NAME_MAX` in the sidebar); detail views show the full name.
 */
export function truncateMiddle(name: string, max = 24): string {
	const chars = [...name];
	if (chars.length <= max) return name;
	const keep = Math.max(max - 1, 2);
	const dot = name.lastIndexOf('.');
	const ext = dot > 0 && name.length - dot <= 10 ? name.length - dot : 0;
	// Most of the room goes to the start, which tells names apart; the end keeps
	// the last few characters, or the extension and the two before it.
	const tail = Math.min(Math.max(5, ext + 2), keep - 1);
	const head = keep - tail;
	return `${chars.slice(0, head).join('')}…${chars.slice(chars.length - tail).join('')}`;
}
