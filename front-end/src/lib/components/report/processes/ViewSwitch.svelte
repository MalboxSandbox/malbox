<script lang="ts">
	import type { ProcessViewMode } from '#lib/report/processLayout.ts';

	/** Switches a process tree between its three views. */
	interface Props {
		value: ProcessViewMode;
		onchange: (value: ProcessViewMode) => void;
	}
	let { value, onchange }: Props = $props();

	const VIEWS: { id: ProcessViewMode; label: string }[] = [
		{ id: 'tree', label: 'Tree' },
		{ id: 'list', label: 'List' },
		{ id: 'graph', label: 'Graph' }
	];
	const index = $derived(VIEWS.findIndex((v) => v.id === value));
</script>

<span
	role="group"
	aria-label="View"
	class="relative flex rounded-lg bg-[var(--color-bg-secondary)] p-0.5"
>
	<span
		class="absolute left-0.5 top-0.5 h-[26px] w-14 rounded-md bg-[var(--color-bg-card)] transition-transform duration-300 ease-out motion-reduce:transition-none"
		style="transform: translateX({index * 100}%)"
	></span>
	{#each VIEWS as v (v.id)}
		<button
			type="button"
			aria-pressed={value === v.id}
			onclick={() => onchange(v.id)}
			class="relative h-[26px] w-14 rounded-md text-xs font-medium transition-colors hover:text-[var(--color-text-primary)] {value ===
			v.id
				? 'text-[var(--color-text-primary)]'
				: 'text-[var(--color-text-secondary)]'}">{v.label}</button
		>
	{/each}
</span>
