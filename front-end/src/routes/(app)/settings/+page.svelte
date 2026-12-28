<script lang="ts">
	import Icon from '#lib/components/ui/Icon.svelte';
	import { icons } from '#lib/icons/index.ts';
	import { auth } from '#lib/stores/auth.svelte.ts';
	import { SETTINGS_SECTIONS } from '#lib/settings/sections.ts';

	const sections = $derived(
		SETTINGS_SECTIONS.filter((s) => !s.permission || auth.can(s.permission))
	);
</script>

<div class="mx-auto max-w-7xl space-y-6">
	<h1 class="heading-1">Settings</h1>

	<div class="grid grid-cols-1 gap-4 md:grid-cols-2">
		{#each sections as s (s.href)}
			<a
				href={s.href}
				class="group flex items-start gap-4 rounded-2xl bg-[var(--color-bg-secondary)] p-6 transition-colors hover:bg-[var(--color-bg-tertiary)]"
			>
				<div
					class="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-[var(--color-bg-tertiary)] text-[var(--color-text-secondary)] transition-colors group-hover:bg-[var(--color-bg-card)] group-hover:text-[var(--color-accent)]"
				>
					<Icon path={icons[s.icon]} class="size-5" />
				</div>
				<div class="min-w-0">
					<h2 class="heading-2">{s.title}</h2>
					<p class="mt-1 text-sm text-[var(--color-text-secondary)]">{s.description}</p>
				</div>
			</a>
		{/each}
	</div>
</div>
