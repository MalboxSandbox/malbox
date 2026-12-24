import type { Section } from '#lib/api/types.ts';
import { number, text } from './tables.ts';

/** How many strings before and after one still say something about it. */
const AROUND = 3;

/** The strings on either side of `offset` in a section listing a file's strings by offset. */
export function nearbyStrings(
	section: Section,
	offset: number
): { offset: number; text: string }[] {
	const strings = (section.blocks ?? [])
		.filter((b) => b.type === 'table')
		.flatMap((b) => b.rows)
		.flatMap((r) => {
			const at = number(r, 'offset');
			const value = text(r, 'string');
			return at === null || value === null ? [] : [{ offset: at, text: value }];
		})
		.sort((a, b) => a.offset - b.offset);
	const before = strings.filter((s) => s.offset < offset).slice(-AROUND);
	const after = strings.filter((s) => s.offset > offset).slice(0, AROUND);
	return [...before, ...after];
}
