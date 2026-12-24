<script lang="ts">
	import { fly } from 'svelte/transition';
	import { cubicOut } from 'svelte/easing';
	import { defaultConfig, type SubmissionConfig } from '#lib/submission/config.ts';
	import FileStep from './submission/FileStep.svelte';
	import UrlStep from './submission/UrlStep.svelte';

	const TABS = [
		{ id: 'file', label: 'File' },
		{ id: 'url', label: 'URL or Hash' }
	] as const;

	let tab = $state<(typeof TABS)[number]['id']>('file');
	let file = $state.raw<File | null>(null);
	let config = $state.raw<SubmissionConfig>(defaultConfig());

	const enter = { y: 20, duration: 300, easing: cubicOut };
</script>

<div class="overflow-hidden rounded-2xl bg-[var(--color-bg-secondary)] p-8 max-md:p-5">
	<div class="mb-6 flex justify-center gap-2">
		{#each TABS as t (t.id)}
			<button
				type="button"
				aria-pressed={tab === t.id}
				onclick={() => (tab = t.id)}
				class="rounded-lg px-4 py-2 transition-colors {tab === t.id
					? 'bg-[var(--color-tab-active)] text-[var(--color-text-primary)]'
					: 'text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)]'}"
			>
				{t.label}
			</button>
		{/each}
	</div>

	{#if tab === 'file'}
		<div in:fly={enter}>
			<FileStep bind:file bind:config />
			<div
				class="mt-4 flex flex-wrap justify-between gap-2 text-sm text-[var(--color-text-secondary)]"
			>
				<span>Supported formats: PE, ELF, Mach-O, PDF, Office, scripts, archives</span>
				<span>Maximum size: 256MB</span>
			</div>
		</div>
	{:else}
		<div in:fly={enter}>
			<UrlStep bind:config />
			<div
				class="mt-6 flex flex-wrap justify-between gap-2 text-sm text-[var(--color-text-secondary)]"
			>
				<span>
					Supported: URLs (HTTP/HTTPS, .onion) and hashes (MD5, SHA-1, SHA-256, SHA-512)
				</span>
				<span>Maximum length: 2048 characters</span>
			</div>
		</div>
	{/if}
</div>
