<script lang="ts">
	import { afterNavigate } from '$app/navigation';
	import { page } from '$app/state';
	import Sidebar from '#lib/components/Sidebar.svelte';
	import GlobalSearch from '#lib/components/search/GlobalSearch.svelte';
	import { sidebar } from '#lib/stores/sidebar.svelte.ts';
	import { pivotTrail } from '#lib/search/history.svelte.ts';

	let { children }: { children?: import('svelte').Snippet } = $props();

	// The search page's own field replaces the top-bar one until a search runs.
	const searchHome = $derived(
		page.url.pathname === '/search' &&
			!page.url.searchParams.get('q')?.trim() &&
			page.url.searchParams.getAll('f').length === 0
	);

	// Searches, samples and indicator pages form the pivot trail shown on
	// indicator pages; any other page ends it.
	afterNavigate(({ to }) => {
		if (to?.url) pivotTrail.visit(to.url);
	});
</script>

<div class="flex h-screen bg-[var(--color-bg-primary)]">
	<Sidebar />

	<main
		class="flex-1 overflow-auto transition-[margin-left] duration-200 ease-out"
		style:margin-left="{sidebar.width(page.url.pathname)}px"
	>
		<!-- Same padding and max width as page content, so the search bar's right
		     edge lines up with the content column on wide screens. -->
		<header
			class="relative z-30 flex h-[60px] items-center border-b border-[var(--color-border)] px-8"
		>
			<div class="mx-auto flex w-full max-w-7xl justify-end">
				{#if !searchHome}
					<GlobalSearch />
				{/if}
			</div>
		</header>
		<!-- The first line of a page (its breadcrumb) shares its middle with the
		     rail's first icon and the panel's first row. -->
		<div class="px-8 pb-8 pt-[21px]">
			{@render children?.()}
		</div>
	</main>
</div>
