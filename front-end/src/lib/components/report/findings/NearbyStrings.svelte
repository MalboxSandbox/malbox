<script lang="ts">
	import { getFindingLinks } from './state.svelte.ts';
	import { nearbyStrings } from '#lib/report/findings/nearby.ts';

	/**
	 * The strings next to an address in the file, which often say what it is
	 * for. A file can have thousands, so they load when asked for.
	 */
	interface Props {
		pluginKey: string;
		section: string;
		offset: number;
	}
	let { pluginKey, section, offset }: Props = $props();

	const links = getFindingLinks();
	const entry = $derived(links?.loader().get(pluginKey, section));
	const strings = $derived(entry?.section ? nearbyStrings(entry.section, offset) : null);
	const load = () => links?.loader().request(pluginKey, section);
</script>

{#if strings}
	{#each strings as s (s.offset)}
		<div class="string">{s.text}</div>
	{:else}
		<div class="faint">None</div>
	{/each}
{:else if entry && !entry.error}
	<div class="faint">Loading…</div>
{:else}
	<button type="button" class="show" onclick={load}
		>{entry?.error ? "Couldn't load, retry" : 'Show'}</button
	>
{/if}

<style>
	.string {
		overflow-wrap: anywhere;
		white-space: pre-wrap;
	}
	.faint {
		color: var(--color-text-secondary);
	}
	.show {
		color: #8b9cfc;
	}
	.show:hover {
		color: var(--color-text-primary);
	}
</style>
