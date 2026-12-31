<script lang="ts">
	import { page } from '$app/state';
	import type { Component } from 'svelte';
	import {
		BlocksIcon,
		ChevronDownIcon,
		ChevronRightIcon,
		DiscIcon,
		HouseIcon,
		InboxIcon,
		LogOutIcon,
		MenuIcon,
		PanelLeftCloseIcon,
		PanelLeftOpenIcon,
		PlugIcon,
		ScanSearchIcon,
		ScrollTextIcon,
		SearchIcon,
		ServerIcon,
		SettingsIcon,
		StoreIcon,
		UserIcon,
		UsersIcon,
		WebhookIcon
	} from '@lucide/svelte';
	import Logo from '#lib/components/ui/Logo.svelte';
	import Icon from '#lib/components/ui/Icon.svelte';
	import Popover from '#lib/components/ui/Popover.svelte';
	import ScoreCircle from '#lib/components/report/ScoreCircle.svelte';
	import { auth } from '#lib/stores/auth.svelte.ts';
	import { sidebar, isSettingsPage } from '#lib/stores/sidebar.svelte.ts';
	import { reportStore, type ReportNavSub } from '#lib/stores/report.svelte.ts';
	import { SETTINGS_SECTIONS } from '#lib/settings/sections.ts';
	import { SIDEBAR_NAME_MAX, truncateMiddle } from '#lib/api/format.ts';

	/**
	 * The icon rail with the app's places, always shown, and beside it on a
	 * submission the report's views, the open view's topics and the sections of
	 * the topic being read; on a settings page, the settings sections.
	 */

	interface Place {
		href: string;
		label: string;
		icon: Component;
		/** Paths that belong to this place besides its own. */
		also?: string[];
	}
	const PLACES: Place[] = [
		{ href: '/dashboard', label: 'Home', icon: HouseIcon },
		{ href: '/submissions', label: 'Submissions', icon: InboxIcon, also: ['/samples'] },
		{ href: '/search', label: 'Search', icon: SearchIcon, also: ['/indicators'] },
		{ href: '/marketplace', label: 'Marketplace', icon: StoreIcon },
		{ href: '/automation', label: 'Automation API', icon: WebhookIcon }
	];
	const SETTINGS_ICONS: Record<string, Component> = {
		'/settings/account': UserIcon,
		'/settings/users': UsersIcon,
		'/settings/audit': ScrollTextIcon,
		'/settings/machines': ServerIcon,
		'/settings/images': DiscIcon,
		'/settings/plugins': PlugIcon,
		'/settings/identification': ScanSearchIcon,
		'/settings/transforms': BlocksIcon,
		'/settings/context-menu': MenuIcon
	};

	const FOCUS = 'focus-visible:outline-2 focus-visible:outline-[var(--color-accent)]';
	const RAIL_BUTTON = `group/rb relative flex size-[38px] items-center justify-center rounded-[10px] transition-colors ${FOCUS}`;
	// The place you are in on the rail reads in the primary blue; the open
	// view in the panel is a quiet white highlight.
	const RAIL_ON = 'bg-[var(--color-accent)]/15 text-[var(--color-accent-hover)]';
	const RAIL_IDLE =
		'text-[var(--color-text-secondary)] hover:bg-[var(--color-bg-tertiary)] hover:text-[var(--color-text-primary)]';
	const TIP =
		'pointer-events-none absolute left-[calc(100%+10px)] top-1/2 z-50 -translate-y-1/2 whitespace-nowrap rounded-lg border border-[var(--color-border)] bg-[var(--color-bg-card)] px-2.5 py-1 text-xs font-medium text-[var(--color-text-primary)] opacity-0 transition-opacity group-hover/rb:opacity-100 group-focus-visible/rb:opacity-100';
	const ROW = `flex h-[34px] items-center gap-2.5 rounded-lg px-2.5 text-sm font-medium transition-colors ${FOCUS}`;
	const ROW_ON = 'bg-[var(--color-bg-card)] text-[var(--color-text-primary)]';
	const ROW_IDLE =
		'text-[var(--color-text-secondary)] hover:bg-[var(--color-bg-tertiary)] hover:text-[var(--color-text-primary)]';
	// Panel lists start where the rail's first icon does: the rail pads 12px
	// above 38px buttons, so a 34px row needs 14px to share their middle.
	const PANEL_LIST = 'flex min-h-0 flex-1 flex-col gap-px overflow-y-auto px-2.5 pb-2.5 pt-3.5';
	const ICON_BUTTON = `flex size-7 shrink-0 items-center justify-center rounded-md text-[var(--color-text-secondary)] transition-colors hover:bg-[var(--color-bg-card)] hover:text-[var(--color-text-primary)] ${FOCUS}`;

	const path = $derived(page.url.pathname);
	const within = (p: string) => path === p || path.startsWith(`${p}/`);
	const placeOn = (p: Place) => [p.href, ...(p.also ?? [])].some(within);

	const userName = $derived(auth.user?.display_name ?? auth.user?.username ?? '');
	let accountOpen = $state(false);

	const samplePage = $derived(reportStore.samplePage);
	const settingsPanel = $derived(!samplePage && isSettingsPage(path));
	const panelOpen = $derived(sidebar.panelOpen(path));
	const settingsRows = $derived(
		SETTINGS_SECTIONS.filter((s) => !s.permission || auth.can(s.permission))
	);

	// ---- the open view: topics, and the sections of the topic being read ----
	const activeView = $derived(samplePage?.views.find((v) => v.active) ?? null);
	// The sidebar shows two levels under a view: what deeper sections there
	// are stay on the page.
	const subs = $derived(activeView?.subs.filter((s) => (s.depth ?? 0) <= 1) ?? []);
	const topics = $derived(subs.filter((s) => !s.group));
	const childrenOf = (id: string) => subs.filter((s) => s.group === id);
	const scrollTargets = $derived(subs.filter((s) => !s.href));

	let activeSectionId = $state('');
	/** A topic opened with its chevron, besides the one being read. */
	let peek = $state<string | null>(null);
	/** The topic being read, closed with its chevron until reading moves on. */
	let shut = $state<string | null>(null);

	const isOn = (s: ReportNavSub) => (s.href ? !!s.current : activeSectionId === s.id);
	// The topic being read: that of the open link (a selected file) or of the
	// section in view.
	const activeGroup = $derived.by(() => {
		const current =
			subs.find((s) => s.href && s.current) ?? subs.find((s) => s.id === activeSectionId);
		return current ? (current.group ?? current.id) : null;
	});
	const opened = (id: string) => (id === activeGroup && id !== shut) || id === peek;
	function toggleTopic(id: string) {
		if (opened(id)) {
			if (peek === id) peek = null;
			if (id === activeGroup) shut = id;
		} else {
			peek = id;
			if (shut === id) shut = null;
		}
	}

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

	// Reset when another sample or view opens.
	let lastKey: string | null = null;
	$effect(() => {
		const key = `${samplePage?.sha256 ?? ''}:${activeView?.id ?? ''}`;
		if (key !== lastKey) {
			lastKey = key;
			activeSectionId = '';
			peek = null;
			shut = null;
		}
	});
	// Reading into the peeked topic makes it the open one; reading on past a
	// closed one lets the next open by itself.
	$effect(() => {
		if (peek !== null && activeGroup === peek) peek = null;
		if (shut !== null && activeGroup !== shut) shut = null;
	});

	// Scroll-spy: highlight whichever section currently sits near the top of the
	// scroll area. Re-evaluated on scroll (rAF-throttled) and when the list changes.
	$effect(() => {
		if (!samplePage) return;
		const order = scrollTargets.map((s) => s.id);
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

{#snippet entry(s: ReportNavSub, cls: string)}
	{#if s.href}
		<a href={s.href} class={cls} aria-current={s.current ? 'page' : undefined} title={s.label}>
			<span class="min-w-0 flex-1 truncate">{s.label}</span>
		</a>
	{:else}
		<button
			type="button"
			onclick={() => scrollToSection(s.id)}
			class="{cls} text-left"
			title={s.label}
		>
			<span class="min-w-0 flex-1 truncate">{s.label}</span>
		</button>
	{/if}
{/snippet}

<aside class="fixed left-0 top-0 z-30 flex h-screen" aria-label="Sidebar">
	<!-- Rail: the app's places, always there -->
	<div
		class="flex h-full w-[60px] shrink-0 flex-col items-center border-r border-[var(--color-border)] bg-[var(--color-bg-secondary)]"
	>
		<a
			href="/dashboard"
			aria-label="Malbox home"
			class="flex h-[60px] w-full shrink-0 items-center justify-center border-b border-[var(--color-border)] {FOCUS}"
		>
			<Logo iconSize="w-7 h-7" showText={false} />
		</a>
		<nav aria-label="Main" class="flex flex-col gap-1 pt-3">
			{#each PLACES as p (p.href)}
				<a
					href={p.href}
					aria-label={p.label}
					aria-current={placeOn(p) ? 'page' : undefined}
					class="{RAIL_BUTTON} {placeOn(p) ? RAIL_ON : RAIL_IDLE}"
				>
					<p.icon class="size-[18px]" aria-hidden="true" />
					<span class={TIP}>{p.label}</span>
				</a>
			{/each}
		</nav>
		<div class="mt-auto flex flex-col items-center gap-1.5 pb-3.5">
			{#if sidebar.hasPanel(path) && sidebar.collapsed}
				<button
					type="button"
					onclick={() => sidebar.toggle()}
					aria-label="Show panel"
					class="{RAIL_BUTTON} {RAIL_IDLE}"
				>
					<PanelLeftOpenIcon class="size-[18px]" aria-hidden="true" />
					<span class={TIP}>Show panel</span>
				</button>
			{/if}
			<a
				href="/settings"
				aria-label="Settings"
				aria-current={within('/settings') ? 'page' : undefined}
				class="{RAIL_BUTTON} {within('/settings') ? RAIL_ON : RAIL_IDLE}"
			>
				<SettingsIcon class="size-[18px]" aria-hidden="true" />
				<span class={TIP}>Settings</span>
			</a>
			<div class="relative mt-1 flex w-[60px] justify-center">
				<button
					type="button"
					aria-label="Account: {userName}"
					aria-expanded={accountOpen}
					onclick={() => (accountOpen = !accountOpen)}
					class="flex size-7 items-center justify-center rounded-full bg-[var(--color-accent)] text-xs font-semibold leading-none text-white {FOCUS}"
				>
					{userName.charAt(0).toUpperCase()}
				</button>
				{#if accountOpen}
					<Popover
						label="Account"
						place="beside"
						width="w-56"
						onclose={() => (accountOpen = false)}
					>
						<div class="truncate px-2 pb-1.5 pt-1 text-[13px] font-semibold">{userName}</div>
						<a
							href="/settings/account"
							onclick={() => (accountOpen = false)}
							class="flex h-8 items-center gap-2 rounded-lg px-2 text-[var(--color-text-secondary)] transition-colors hover:bg-[var(--color-bg-tertiary)] hover:text-[var(--color-text-primary)] {FOCUS}"
						>
							<UserIcon class="size-4" aria-hidden="true" />Account
						</a>
						<button
							type="button"
							onclick={() => auth.logout()}
							class="flex h-8 w-full items-center gap-2 rounded-lg px-2 text-left text-[var(--color-text-secondary)] transition-colors hover:bg-[var(--color-bg-tertiary)] hover:text-[var(--color-text-primary)] {FOCUS}"
						>
							<LogOutIcon class="size-4" aria-hidden="true" />Log out
						</button>
					</Popover>
				{/if}
			</div>
		</div>
	</div>

	{#if panelOpen}
		<!-- Panel: what this page holds -->
		<div
			class="flex h-full w-[248px] shrink-0 flex-col border-r border-[var(--color-border)] bg-[var(--color-bg-secondary)]"
		>
			{#if samplePage}
				<div
					class="flex h-[60px] shrink-0 items-center gap-2.5 border-b border-[var(--color-border)] pl-3.5 pr-2"
				>
					<ScoreCircle
						score={samplePage.score}
						classification={samplePage.classification}
						analyzing={samplePage.analyzing}
						incomplete={samplePage.incomplete}
						size={30}
						showLabel={false}
					/>
					<div class="min-w-0 flex-1">
						<div
							class="truncate text-[13px] font-semibold text-[var(--color-text-primary)]"
							title={samplePage.name}
						>
							{truncateMiddle(samplePage.name, SIDEBAR_NAME_MAX)}
						</div>
						<div class="truncate text-xs text-[var(--color-text-secondary)]">
							{samplePage.fileLabel}
						</div>
					</div>
					<button
						type="button"
						onclick={() => sidebar.toggle()}
						aria-label="Hide panel"
						title="Hide panel"
						class={ICON_BUTTON}
					>
						<PanelLeftCloseIcon class="size-4" aria-hidden="true" />
					</button>
				</div>

				<nav aria-label="Report" class={PANEL_LIST}>
					{#each samplePage.views as view (view.id)}
						<a
							href={view.href}
							aria-current={view.active ? 'page' : undefined}
							class="{ROW} shrink-0 {view.active ? ROW_ON : ROW_IDLE}"
						>
							<Icon
								path={view.icon}
								viewBox="0 0 24 24"
								fill="none"
								stroke="currentColor"
								strokeWidth={2}
								stroke-linecap="round"
								stroke-linejoin="round"
								class="size-4 shrink-0"
							/>
							<span class="min-w-0 flex-1 truncate">{view.label}</span>
							{#if view.count}
								<span class="text-xs font-normal text-[var(--color-text-secondary)] tabular-nums"
									>{view.count}</span
								>
							{/if}
						</a>
						{#if view.active && topics.length > 0}
							<div class="relative mb-1.5 mt-0.5 flex shrink-0 flex-col">
								<span
									aria-hidden="true"
									class="absolute bottom-1 left-[17px] top-1 w-px bg-[var(--color-border)]"
								></span>
								{#each topics as t (t.id)}
									{@const kids = childrenOf(t.id)}
									{@const open = kids.length > 0 && opened(t.id)}
									{@const childOn = kids.some(isOn)}
									{@const bar = isOn(t) && !childOn}
									<div class="group/t relative flex items-center">
										{#if bar}
											<span
												aria-hidden="true"
												class="absolute bottom-1.5 left-4 top-1.5 w-[3px] rounded-sm bg-[var(--color-text-primary)]"
											></span>
										{/if}
										{@render entry(
											t,
											`flex h-[30px] min-w-0 flex-1 items-center rounded-lg pl-9 pr-1 text-sm transition-colors ${FOCUS} ${
												t.tone === 'danger'
													? 'text-red-300'
													: bar || childOn || open
														? 'font-medium text-[var(--color-text-primary)]'
														: 'text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)]'
											} ${t.dimmed ? 'opacity-70' : ''}`
										)}
										{#if t.meta}
											<span
												class="shrink-0 pl-1 text-xs tabular-nums {t.tone === 'danger'
													? 'text-red-300'
													: 'text-[var(--color-text-secondary)]'} {kids.length > 0 ? '' : 'pr-2.5'}"
												>{t.meta}</span
											>
										{/if}
										{#if kids.length > 0}
											<button
												type="button"
												aria-label="{open ? 'Close' : 'Open'} {t.label}"
												aria-expanded={open}
												onclick={() => toggleTopic(t.id)}
												class="ml-0.5 mr-1 flex size-5 shrink-0 items-center justify-center rounded text-[var(--color-text-secondary)] transition-opacity hover:text-[var(--color-text-primary)] {open
													? ''
													: 'opacity-0 focus-visible:opacity-100 group-hover/t:opacity-100'} {FOCUS}"
											>
												{#if open}
													<ChevronDownIcon class="size-3" aria-hidden="true" />
												{:else}
													<ChevronRightIcon class="size-3" aria-hidden="true" />
												{/if}
											</button>
										{/if}
									</div>
									{#if open}
										<div class="relative mb-1 flex flex-col">
											<span
												aria-hidden="true"
												class="absolute bottom-[3px] left-[37px] top-[3px] w-px bg-[var(--color-border)]"
											></span>
											{#each kids as c (c.id)}
												{@const on = isOn(c)}
												<div class="relative flex items-center">
													{#if on}
														<span
															aria-hidden="true"
															class="absolute bottom-[5px] left-9 top-[5px] w-[3px] rounded-sm bg-[var(--color-text-primary)]"
														></span>
													{/if}
													{@render entry(
														c,
														`flex h-7 min-w-0 flex-1 items-center rounded-lg pl-[52px] pr-1 text-sm transition-colors ${FOCUS} ${
															on
																? 'font-medium text-[var(--color-text-primary)]'
																: 'text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)]'
														} ${c.dimmed ? 'opacity-70' : ''}`
													)}
													{#if c.meta}
														<span
															class="shrink-0 pl-1 pr-2.5 text-xs tabular-nums text-[var(--color-text-secondary)]"
															>{c.meta}</span
														>
													{/if}
												</div>
											{/each}
										</div>
									{/if}
								{/each}
							</div>
						{/if}
					{/each}
				</nav>
			{:else if settingsPanel}
				<div
					class="flex h-[60px] shrink-0 items-center gap-2.5 border-b border-[var(--color-border)] pl-[18px] pr-2"
				>
					<a
						href="/settings"
						class="min-w-0 flex-1 truncate text-[15px] font-semibold text-[var(--color-text-primary)] {FOCUS}"
						>Settings</a
					>
					<button
						type="button"
						onclick={() => sidebar.toggle()}
						aria-label="Hide panel"
						title="Hide panel"
						class={ICON_BUTTON}
					>
						<PanelLeftCloseIcon class="size-4" aria-hidden="true" />
					</button>
				</div>
				<nav aria-label="Settings" class={PANEL_LIST}>
					{#each settingsRows as s (s.href)}
						{@const Glyph = SETTINGS_ICONS[s.href] ?? SettingsIcon}
						<a
							href={s.href}
							aria-current={within(s.href) ? 'page' : undefined}
							class="{ROW} {within(s.href) ? ROW_ON : ROW_IDLE}"
						>
							<Glyph class="size-4 shrink-0" aria-hidden="true" />
							<span class="min-w-0 flex-1 truncate">{s.title}</span>
						</a>
					{/each}
				</nav>
			{/if}
		</div>
	{/if}
</aside>
