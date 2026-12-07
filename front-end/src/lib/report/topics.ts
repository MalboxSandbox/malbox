/**
 * Well-known section topics (`Section.topic`), in the order a tab shows
 * them. Documented in docs/reference/plugin-sdk/results.mdx.
 */
export const TOPICS = [
	{ id: 'summary', label: 'File summary' },
	{ id: 'detections', label: 'Detections' },
	{ id: 'intel', label: 'Threat intelligence' },
	{ id: 'capabilities', label: 'Capabilities' },
	{ id: 'structure', label: 'File structure' },
	{ id: 'imports', label: 'Imports & libraries' },
	{ id: 'code', label: 'Code & scripts' },
	{ id: 'strings', label: 'Strings' },
	{ id: 'embedded', label: 'Embedded content' },
	{ id: 'packing', label: 'Packing & obfuscation' },
	{ id: 'metadata', label: 'Metadata' },
	{ id: 'signatures', label: 'Signatures & certificates' },
	{ id: 'network', label: 'Network' },
	{ id: 'processes', label: 'Processes' },
	{ id: 'filesystem', label: 'File system' },
	{ id: 'registry', label: 'Registry' },
	{ id: 'memory', label: 'Memory' },
	{ id: 'behavior', label: 'Behavior' },
	{ id: 'diagnostics', label: 'Diagnostics' }
] as const;

const LABELS: Record<string, string> = Object.fromEntries(TOPICS.map((t) => [t.id, t.label]));
const RANKS: Record<string, number> = Object.fromEntries(TOPICS.map((t, i) => [t.id, i]));

/** Remarks about the analysis rather than the sample: always the last topic. */
export const LAST_TOPIC = 'diagnostics';

/** The topic's label: the well-known one, else the id in words (`my-topic` → `My topic`). */
export function topicLabel(id: string): string {
	if (Object.hasOwn(LABELS, id)) return LABELS[id];
	const words = id.replace(/[-_]+/g, ' ').trim();
	return words.charAt(0).toUpperCase() + words.slice(1);
}

/** Where a well-known topic goes among the others; null for any other topic. */
export function topicRank(id: string): number | null {
	return Object.hasOwn(RANKS, id) ? RANKS[id] : null;
}
