<script lang="ts">
	import { page } from '$app/state';
	import Logo from '#lib/components/ui/Logo.svelte';
	import Icon from '#lib/components/ui/Icon.svelte';
	import { auth } from '#lib/stores/auth.svelte.ts';
	import { sidebar } from '#lib/stores/sidebar.svelte.ts';
	import { reportStore } from '#lib/stores/report.svelte.ts';
	import { icons, type IconName } from '#lib/icons/index.ts';
	import ScoreCircle from '#lib/components/report/ScoreCircle.svelte';
	import { SIDEBAR_NAME_MAX, truncateMiddle } from '#lib/api/format.ts';

	const navItems: { href: string; icon: IconName; label: string }[] = [
		{ href: '/dashboard', icon: 'home', label: 'Home' },
		{ href: '/submissions', icon: 'upload', label: 'Submissions' },
		{ href: '/search', icon: 'lookup', label: 'Search' },
		{ href: '/marketplace', icon: 'marketplace', label: 'Marketplace' },
		{ href: '/automation', icon: 'api', label: 'Automation API' },
		{ href: '/workbench', icon: 'workbench', label: 'Workbench' }
	];

	const isActive = (href: string) => page.url.pathname === href;

	const userName = $derived(auth.user?.display_name ?? auth.user?.username ?? '');

	const samplePage = $derived(reportStore.samplePage);
	// On a submission the sidebar lists the report's views; the open view's
	// sections (entries without a link) scroll the page and follow it.
	const activeView = $derived(samplePage?.views.find((v) => v.active) ?? null);
	const dynamicSections = $derived(activeView?.subs.filter((s) => !s.href) ?? []);
	// Entries listed under another one (a topic's sections) show only while
	// that entry or one of its own is the section in view.
	const activeGroup = $derived.by(() => {
		const current = activeView?.subs.find((s) => s.id === activeSectionId);
		return current ? (current.group ?? current.id) : null;
	});
	const shownSubs = $derived(
		activeView?.subs.filter((s) => !s.group || s.group === activeGroup) ?? []
	);

	let activeSectionId = $state('');

	// A section counts as "current" once its top scrolls above this line (px from
	// the top of the scroll area), leaving room for the section heading.
	const SPY_OFFSET = 130;

	// While a click-triggered smooth scroll is in flight we pin the highlight to the
	// clicked target instead of letting it walk through every section we pass.
	let programmatic = false;
	let programmaticTarget: string | null = null;
	let programmaticTimer: ReturnType<typeof setTimeout> | undefined;

	// The report content scrolls inside <main> (overflow-auto), not the window, so
	// resolve the nearest scrollable ancestor rather than assuming the document.
	function findScroller(el: HTMLElement): HTMLElement {
		let node: HTMLElement | null = el.parentElement;
		while (node) {
			const overflowY = getComputedStyle(node).overflowY;
			if (
				(overflowY === 'auto' || overflowY === 'scroll') &&
				node.scrollHeight > node.clientHeight
			) {
				return node;
			}
			node = node.parentElement;
		}
		return (document.scrollingElement as HTMLElement | null) ?? document.documentElement;
	}

	function scrollToSection(id: string) {
		const el = document.getElementById(`section-${id}`);
		if (!el) return;
		activeSectionId = id;
		programmatic = true;
		programmaticTarget = id;
		clearTimeout(programmaticTimer);
		programmaticTimer = setTimeout(() => {
			programmatic = false;
			programmaticTarget = null;
		}, 1200);
		el.scrollIntoView({ behavior: 'smooth', block: 'start' });
	}

	// Reset to the first section when navigating to a different sample.
	let lastSha: string | null = null;
	$effect(() => {
		const sha = samplePage?.sha256 ?? null;
		if (sha !== lastSha) {
			lastSha = sha;
			activeSectionId = '';
		}
	});

	// Scroll-spy: highlight whichever section currently sits near the top of the
	// scroll area. Re-evaluated on scroll (rAF-throttled) and when the list changes.
	$effect(() => {
		if (!samplePage) return;
		const order = dynamicSections.map((s) => s.id);
		if (order.length === 0) return;

		let scroller: HTMLElement | null = null;
		let queued = false;

		function settle(current: string) {
			if (programmatic) {
				// Stay pinned to the click target until we actually reach it.
				if (current === programmaticTarget) {
					programmatic = false;
					programmaticTarget = null;
					clearTimeout(programmaticTimer);
				}
				return;
			}
			activeSectionId = current;
		}

		function recompute() {
			queued = false;
			const els = order
				.map((id) => ({ id, el: document.getElementById(`section-${id}`) }))
				.filter((s): s is { id: string; el: HTMLElement } => s.el !== null);
			if (els.length === 0) return;

			scroller ??= findScroller(els[0].el);

			// At the bottom the last section may be too short to reach the line, so
			// snap to it once the scroll area can't go any further.
			if (scroller.scrollTop + scroller.clientHeight >= scroller.scrollHeight - 4) {
				settle(els[els.length - 1].id);
				return;
			}

			let current = els[0].id;
			let bestTop = -Infinity;
			for (const { id, el } of els) {
				const top = el.getBoundingClientRect().top;
				if (top <= SPY_OFFSET && top > bestTop) {
					bestTop = top;
					current = id;
				}
			}
			settle(current);
		}

		function onScroll() {
			if (queued) return;
			queued = true;
			requestAnimationFrame(recompute);
		}

		const raf = requestAnimationFrame(recompute);
		// Capture phase so this one window-level listener also catches scroll events
		// from the inner <main> scroller (scroll doesn't bubble).
		window.addEventListener('scroll', onScroll, { passive: true, capture: true });

		return () => {
			cancelAnimationFrame(raf);
			window.removeEventListener('scroll', onScroll, true);
		};
	});
</script>

<aside
	class="group/sidebar h-screen bg-[var(--color-bg-secondary)] border-r border-[var(--color-border)] flex flex-col fixed left-0 top-0 transition-[width] duration-300 ease-out z-30
		{sidebar.collapsed ? 'w-[72px]' : 'w-64'}"
>
	<!-- Toggle button -->
	<button
		type="button"
		onclick={() => sidebar.toggle()}
		class="absolute -right-3 top-1/2 -translate-y-1/2 z-40
			w-5 h-14 rounded-lg overflow-hidden
			bg-[var(--color-bg-secondary)] border border-[var(--color-border)]
			flex items-center justify-center
			text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)] hover:border-[var(--color-text-secondary)]/30
			opacity-0 group-hover/sidebar:opacity-100
			transition-all duration-200 hover:scale-105 active:scale-95
			shadow-sm cursor-pointer"
		title={sidebar.collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
	>
		<div
			class="absolute inset-x-0 top-1 bottom-1"
			style="background-image: repeating-linear-gradient(
				-45deg,
				var(--color-border) 0px,
				var(--color-border) 1px,
				transparent 1px,
				transparent 5px
			);
			mask-image: radial-gradient(ellipse at center, black 0%, transparent 75%);"
		></div>
		<svg
			xmlns="http://www.w3.org/2000/svg"
			viewBox="0 0 20 20"
			fill="currentColor"
			class="relative size-3 transition-transform duration-300 ease-out {sidebar.collapsed
				? 'rotate-180'
				: ''}"
		>
			<path
				fill-rule="evenodd"
				d="M11.78 5.22a.75.75 0 0 1 0 1.06L8.06 10l3.72 3.72a.75.75 0 1 1-1.06 1.06l-4.25-4.25a.75.75 0 0 1 0-1.06l4.25-4.25a.75.75 0 0 1 1.06 0Z"
				clip-rule="evenodd"
			></path>
		</svg>
	</button>

	<!-- Logo: as tall as the page's top bar so both bottom borders line up -->
	<div
		class="flex h-[60px] shrink-0 items-center border-b border-[var(--color-border)] px-6 {sidebar.collapsed
			? 'justify-center'
			: ''}"
	>
		<Logo iconSize="w-8 h-8" showText={!sidebar.collapsed} />
	</div>

	<!-- Navigation -->
	{#if samplePage}
		<!-- On a submission: the report's views, the open one's sections under it -->
		<nav
			aria-label="Submission"
			class="flex-1 min-h-0 overflow-y-auto pt-4 pb-4 {sidebar.collapsed ? 'px-2' : 'px-3'}"
		>
			{#if !sidebar.collapsed}
				<div class="text-xs font-medium text-[var(--color-text-secondary)] px-3 mb-2">
					Submission
				</div>
				<div
					class="mx-3 flex items-center gap-2 rounded-lg border border-[var(--color-border)]/60 px-2 py-1.5"
				>
					<ScoreCircle
						score={samplePage.score}
						classification={samplePage.classification}
						analyzing={samplePage.analyzing}
						size={28}
						showLabel={false}
					/>
					<div class="min-w-0">
						<div
							class="truncate text-xs font-semibold text-[var(--color-text-primary)]"
							title={samplePage.name}
						>
							{truncateMiddle(samplePage.name, SIDEBAR_NAME_MAX)}
						</div>
						<div class="truncate text-[11px] leading-[14px] text-[var(--color-text-secondary)]">
							{samplePage.fileLabel}
						</div>
					</div>
				</div>
				<div class="text-xs font-medium text-[var(--color-text-secondary)] px-3 mt-5 mb-2">
					Report
				</div>
			{:else}
				<div class="mb-3 flex justify-center" title={samplePage.name}>
					<ScoreCircle
						score={samplePage.score}
						classification={samplePage.classification}
						analyzing={samplePage.analyzing}
						size={36}
						showLabel={false}
					/>
				</div>
			{/if}

			<div class="space-y-1">
				{#each samplePage.views as view (view.id)}
					<a
						href={view.href}
						aria-current={view.active ? 'page' : undefined}
						class="flex items-center gap-3 px-3 py-2 rounded-lg transition-colors
							{sidebar.collapsed ? 'justify-center px-0' : ''}
							{view.active ? 'text-[#F4F4FF]' : 'text-[#8A8F94] hover:text-[#F4F4FF]'}"
						title={sidebar.collapsed ? view.label : undefined}
					>
						<div
							class="w-10 h-10 shrink-0 rounded-xl flex items-center justify-center transition-colors
								{view.active ? 'bg-[#1D2342] text-[#516CF9]' : 'bg-[#25272C] text-[#8A8F94]'}"
						>
							<Icon
								path={view.icon}
								viewBox="0 0 24 24"
								fill="none"
								stroke="currentColor"
								strokeWidth={2}
								stroke-linecap="round"
								stroke-linejoin="round"
								class="w-[18px] h-[18px]"
							/>
						</div>
						{#if !sidebar.collapsed}
							<span class="text-sm font-medium truncate">{view.label}</span>
							{#if view.count}
								<span class="ml-auto text-xs text-[var(--color-text-secondary)]">{view.count}</span>
							{/if}
						{/if}
					</a>
					{#if view.active && !sidebar.collapsed && view.subs.length > 0}
						<div class="relative mb-1.5 flex flex-col gap-0.5">
							<span
								aria-hidden="true"
								class="absolute left-[31px] top-0 bottom-1.5 w-px bg-[var(--color-border)]"
							></span>
							{#each shownSubs as sub (sub.id)}
								{@const on = sub.href ? !!sub.current : activeSectionId === sub.id}
								{@const cls = `relative flex h-8 items-center gap-2 rounded-lg px-2.5 text-[13px] font-medium transition-colors ${
									on && !sub.depth
										? 'bg-[var(--color-bg-card)] text-[var(--color-text-primary)]'
										: on || activeGroup === sub.id
											? 'text-[var(--color-text-primary)]'
											: 'text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)]'
								} ${sub.dimmed ? 'opacity-70' : ''}`}
								{@const indent = `margin-left: ${52 + (sub.depth ?? 0) * 16}px`}
								{#snippet connector()}
									{#if sub.depth}
										<span
											aria-hidden="true"
											class="absolute -left-0.5 w-1.5 rounded-bl-md border-b-2 border-l-2 border-[var(--color-border)]
												{sub.firstChild ? '-top-1.5 h-[22px]' : '-top-[18px] h-[34px]'}"
										></span>
									{/if}
								{/snippet}
								{#snippet meta()}
									{#if sub.meta}
										<span
											class="text-xs font-normal {sub.tone === 'danger'
												? 'text-red-300'
												: 'text-[var(--color-text-secondary)]'}">{sub.meta}</span
										>
									{/if}
								{/snippet}
								{#if sub.href}
									<a
										href={sub.href}
										class={cls}
										style={indent}
										aria-current={on ? 'page' : undefined}
									>
										{@render connector()}
										<span class="min-w-0 flex-1 truncate">{sub.label}</span>
										{@render meta()}
										{#if sub.icon}
											<span
												class="flex size-[18px] shrink-0 items-center justify-center rounded-md {sub.iconTone ??
													''}"
											>
												<Icon
													path={sub.icon}
													viewBox="0 0 24 24"
													fill="none"
													stroke="currentColor"
													strokeWidth={2}
													stroke-linecap="round"
													stroke-linejoin="round"
													class="size-[11px]"
												/>
											</span>
										{/if}
									</a>
								{:else}
									<button
										type="button"
										onclick={() => scrollToSection(sub.id)}
										class="{cls} w-auto text-left"
										style={indent}
										title={sub.label}
									>
										{@render connector()}
										<span class="min-w-0 flex-1 truncate">{sub.label}</span>
										{@render meta()}
									</button>
								{/if}
							{/each}
						</div>
					{/if}
				{/each}
			</div>
		</nav>

		<a
			href="/submissions"
			class="mx-3 flex shrink-0 items-center gap-2 border-t border-[var(--color-border)] px-3 py-3 text-[13px] font-medium text-[var(--color-text-secondary)] transition-colors hover:text-[var(--color-text-primary)]
				{sidebar.collapsed ? 'justify-center px-0' : ''}"
			title={sidebar.collapsed ? 'Back to submissions' : undefined}
		>
			<svg
				viewBox="0 0 24 24"
				fill="none"
				stroke="currentColor"
				stroke-width="2"
				stroke-linecap="round"
				stroke-linejoin="round"
				class="size-3.5"
				aria-hidden="true"><path d="m12 19-7-7 7-7M19 12H5" /></svg
			>
			{#if !sidebar.collapsed}Back to submissions{/if}
		</a>
	{:else}
		<nav class="flex-1 min-h-0 overflow-y-auto pt-4 pb-4 {sidebar.collapsed ? 'px-2' : 'px-3'}">
			{#if !sidebar.collapsed}
				<div class="text-xs font-medium text-[var(--color-text-secondary)] px-3 mb-3">
					Navigation
				</div>
			{/if}

			<div class="space-y-2">
				{#each navItems as item (item.href)}
					<a
						href={item.href}
						class="flex items-center gap-3 px-3 py-2 rounded-lg transition-colors
						       {sidebar.collapsed ? 'justify-center px-0' : ''}
						       {isActive(item.href) ? 'text-[#F4F4FF]' : 'text-[#8A8F94] hover:text-[#F4F4FF]'}"
						title={sidebar.collapsed ? item.label : undefined}
					>
						<div
							class="w-10 h-10 shrink-0 rounded-xl flex items-center justify-center transition-colors
							       {isActive(item.href) ? 'bg-[#1D2342] text-[#516CF9]' : 'bg-[#25272C] text-[#8A8F94]'}"
						>
							<Icon path={icons[item.icon]} />
						</div>
						{#if !sidebar.collapsed}
							<span class="text-sm font-medium">{item.label}</span>
						{/if}
					</a>
				{/each}
			</div>
		</nav>
	{/if}

	<!-- User Profile -->
	<div class="border-t border-[var(--color-border)] shrink-0 {sidebar.collapsed ? 'p-3' : 'p-4'}">
		{#if sidebar.collapsed}
			<div class="flex justify-center">
				<div
					class="w-8 h-8 rounded-full bg-[var(--color-accent)] flex items-center justify-center text-white text-xs font-semibold leading-none"
				>
					{userName.charAt(0).toUpperCase()}
				</div>
			</div>
		{:else}
			<div class="flex items-center gap-3">
				<div
					class="w-8 h-8 shrink-0 rounded-full bg-[var(--color-accent)] flex items-center justify-center text-white text-xs font-semibold leading-none"
				>
					{userName.charAt(0).toUpperCase()}
				</div>
				<div class="flex-1 min-w-0">
					<div class="text-sm font-medium text-[var(--color-text-primary)] truncate">
						{userName}
					</div>
				</div>
				<a
					href="/settings"
					class="p-2 hover:bg-[var(--color-bg-tertiary)] rounded-lg transition-colors"
					aria-label="Settings"
				>
					<Icon path={icons.settings} class="w-5 h-5 text-[var(--color-text-secondary)]" />
				</a>
				<button
					onclick={() => auth.logout()}
					class="p-2 hover:bg-[var(--color-bg-tertiary)] rounded-lg transition-colors"
					aria-label="Logout"
					title="Logout"
				>
					<svg
						class="w-5 h-5 text-[var(--color-text-secondary)]"
						viewBox="0 0 24 24"
						fill="none"
						stroke="currentColor"
						stroke-width="2"
					>
						<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"></path>
						<polyline points="16 17 21 12 16 7"></polyline>
						<line x1="21" y1="12" x2="9" y2="12"></line>
					</svg>
				</button>
			</div>
		{/if}
	</div>
</aside>
