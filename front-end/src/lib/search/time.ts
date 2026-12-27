const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

/** A short day label: `29 Nov`, or `29 Nov 2025` outside the current year. */
export function shortDate(iso: string, now: Date = new Date()): string {
	const d = new Date(iso);
	if (Number.isNaN(d.getTime())) return iso;
	const base = `${d.getDate()} ${MONTHS[d.getMonth()]}`;
	return d.getFullYear() === now.getFullYear() ? base : `${base} ${d.getFullYear()}`;
}

/** `Just now`, `12m ago`, `5h ago`, then `shortDate`. */
export function relativeTime(iso: string, now: Date = new Date()): string {
	const d = new Date(iso);
	if (Number.isNaN(d.getTime())) return iso;
	const mins = Math.floor((now.getTime() - d.getTime()) / 60000);
	if (mins < 1) return 'Just now';
	if (mins < 60) return `${mins}m ago`;
	if (mins < 24 * 60) return `${Math.floor(mins / 60)}h ago`;
	return shortDate(iso, now);
}

/** `relativeTime` for the middle of a sentence: `just now`, `12m ago`, `29 Nov`. */
export function relativeTimeInline(iso: string, now: Date = new Date()): string {
	const label = relativeTime(iso, now);
	return label === 'Just now' ? 'just now' : label;
}
