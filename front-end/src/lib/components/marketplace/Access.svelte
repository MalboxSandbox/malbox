<script lang="ts">
	import type { ReleaseCapabilities } from '#lib/api/types.ts';
	import { headingClass, headingTag } from '#lib/components/ui/heading.ts';

	/** What a release is granted when it is installed. */
	interface Props {
		capabilities: ReleaseCapabilities;
		/** Heading level of the title. */
		level?: number;
	}
	let { capabilities: caps, level = 3 }: Props = $props();

	const facts = $derived([
		['Network', caps.egress.join(', ') || 'None'],
		['Secrets', caps.secrets.join(', ') || 'None'],
		...(caps.rate.length ? [['Rate limit', caps.rate.join(', ')]] : []),
		...(caps.memory_mb !== null ? [['Memory', `${caps.memory_mb} MiB`]] : []),
		['Sample', caps.sample ? 'Reads the sample' : 'No access']
	]);
</script>

<div>
	<svelte:element this={headingTag(level)} class={headingClass(level)}>Access</svelte:element>
	<dl class="mt-2 grid grid-cols-[92px_minmax(0,1fr)] gap-x-3 gap-y-1.5">
		{#each facts as [label, value] (label)}
			<dt class="text-[var(--color-text-secondary)]">{label}</dt>
			<dd class="break-words">{value}</dd>
		{/each}
	</dl>
</div>
