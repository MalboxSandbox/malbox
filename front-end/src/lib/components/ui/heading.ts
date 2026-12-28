import { getContext, setContext } from 'svelte';

/**
 * Heading levels: size follows depth. A page is h1; whatever sits right under
 * it is h2, and so on. Levels 1 to 4 have their own size (globals.css
 * `heading-1` to `heading-4`); anything deeper is drawn as a label.
 *
 * The sample report: sample h1, open view h2, topic h3, a plugin's section
 * h4, deeper sections and block headings as labels. A dialog starts its own
 * tree at h2.
 */
export type HeadingLevel = 1 | 2 | 3 | 4 | 5 | 6;

export function clampLevel(level: number): HeadingLevel {
	return Math.max(1, Math.min(6, Math.round(level))) as HeadingLevel;
}

/** The element for a level: h1 to h6. */
export function headingTag(level: number): `h${HeadingLevel}` {
	return `h${clampLevel(level)}`;
}

/** The size class for a level; past h4 a heading looks like a label. */
export function headingClass(level: number): string {
	const l = clampLevel(level);
	return l <= 4 ? `heading-${l}` : 'heading-label';
}

const KEY = Symbol('heading-level');

/** Records the level of the heading that owns the content below it. */
export function setHeadingLevel(level: number): void {
	setContext(KEY, clampLevel(level));
}

/** The level of the nearest owning heading, or `fallback` outside one. */
export function getHeadingLevel(fallback = 2): HeadingLevel {
	return getContext<HeadingLevel | undefined>(KEY) ?? clampLevel(fallback);
}
