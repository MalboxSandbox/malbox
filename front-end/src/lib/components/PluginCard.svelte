<script lang="ts">
	import type { MarketplacePlugin } from '#lib/api/types.ts';

	interface Props {
		item: MarketplacePlugin;
	}

	let { item }: Props = $props();

	const gradient = $derived(
		item.plugin_type === 'host'
			? 'bg-gradient-to-br from-[#7B8FD6] via-[#6275BE] to-[#4A5B9D]'
			: 'bg-gradient-to-br from-[#D86B7D] via-[#C4586A] to-[#9D4656]'
	);
	const initials = $derived(item.name.slice(0, 2).toUpperCase());
	const runtime = $derived(
		item.latest?.runtime === 'wasm' ? 'WASM' : item.latest?.runtime === 'python' ? 'Python' : null
	);
</script>

<a
	href="/marketplace/{encodeURIComponent(item.registry)}/{encodeURIComponent(item.name)}"
	class="block bg-[var(--color-bg-secondary)] rounded-xl overflow-hidden hover:ring-2 hover:ring-[var(--color-accent)]/30 transition-all"
>
	<div class="relative h-44 {gradient} flex items-center justify-center">
		<div
			class="w-28 h-28 rounded-full bg-white/20 backdrop-blur-sm flex items-center justify-center"
		>
			<span class="text-white text-4xl font-semibold">{initials}</span>
		</div>
	</div>

	<div class="p-6 space-y-3">
		<div class="flex flex-wrap items-center gap-2">
			<h3 class="text-[var(--color-text-primary)] text-lg font-semibold">{item.name}</h3>
			<span
				class="px-2.5 py-0.5 rounded text-xs font-medium {item.plugin_type === 'host'
					? 'bg-[#6B7FD9]/20 text-[#8B9AE8]'
					: 'bg-[#D86B7D]/20 text-[#E89AA8]'}"
			>
				{item.plugin_type === 'host' ? 'Host' : 'Guest'}
			</span>
			{#if runtime}
				<span class="px-2.5 py-0.5 rounded text-xs font-medium bg-[#516CF9]/20 text-[#7B8FFF]">
					{runtime}
				</span>
			{/if}
			{#if item.update_available}
				<span class="px-2.5 py-0.5 rounded text-xs font-medium bg-amber-400/20 text-amber-300">
					Update available
				</span>
			{:else if item.installed}
				<span class="px-2.5 py-0.5 rounded text-xs font-medium bg-emerald-400/20 text-emerald-300">
					Installed {item.installed.version}
				</span>
			{/if}
			{#if item.latest?.provenance === 'none'}
				<span class="px-2.5 py-0.5 rounded text-xs font-medium bg-red-400/20 text-red-300">
					Unverified build
				</span>
			{/if}
		</div>

		<p class="text-[var(--color-text-secondary)] text-sm">
			by {item.authors[0] ?? item.repository}
		</p>

		<p class="text-[var(--color-text-secondary)] text-sm leading-relaxed">
			{item.description}
		</p>
	</div>
</a>
