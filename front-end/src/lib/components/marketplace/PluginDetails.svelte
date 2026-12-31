<script lang="ts">
	import {
		ArrowLeftIcon,
		ArrowUpIcon,
		DownloadIcon,
		RotateCwIcon,
		SlidersHorizontalIcon,
		Trash2Icon
	} from '@lucide/svelte';
	import type { MarketplacePluginDetail } from '#lib/api/types.ts';
	import {
		installedLabel,
		installPlan,
		shortVersion,
		targetsLabel,
		type Entry
	} from '#lib/marketplace/browse.ts';
	import { failureLine, percentOf, statusLine } from '#lib/marketplace/operation.ts';
	import type { FollowedOperation } from '#lib/marketplace/operations.svelte.ts';
	import Access from './Access.svelte';
	import PluginTile from './PluginTile.svelte';
	import ProgressTrack from './ProgressTrack.svelte';

	/** The plugin picked in the marketplace: what it is, what it needs and what can be done with it. */
	interface Props {
		entry: Entry;
		/** Its releases and requirements; `null` while loading and outside a registry. */
		detail: MarketplacePluginDetail | null;
		detailError: string | null;
		operation: FollowedOperation | null;
		canManage: boolean;
		/** A request is being sent; the actions wait for it. */
		sending: boolean;
		/** Back to the list, where the details take its place. */
		listHref: string;
		/** Where a required plugin is shown; `null` when nothing lists it. */
		hrefOf: (name: string) => string | null;
		oninstall: () => void;
		onoptions: () => void;
		onupdate: () => void;
		onremove: () => void;
		onretry: () => void;
		ondismiss: () => void;
	}
	let {
		entry,
		detail,
		detailError,
		operation,
		canManage,
		sending,
		listHref,
		hrefOf,
		oninstall,
		onoptions,
		onupdate,
		onremove,
		onretry,
		ondismiss
	}: Props = $props();

	const RUNTIME = { native: 'native', python: 'Python', wasm: 'WASM' };
	const STEP = { running: 'Running', done: 'Done', failed: 'Failed' };

	const plugin = $derived(entry.listed);
	const latest = $derived(plugin?.latest ?? null);
	const failed = $derived(!!operation?.view.outcome);
	const running = $derived(!!operation && !failed);
	const plan = $derived(plugin && !entry.installed ? installPlan(plugin) : null);
	let asking = $state(false);

	const web = (url: string | null | undefined) => (url && /^https?:\/\//i.test(url) ? url : null);
	const homepage = $derived(web(plugin?.homepage));

	const facts = $derived.by(() => {
		const all: [string, string | null | undefined][] = [
			[
				'Installed',
				plugin?.installed
					? installedLabel(plugin.installed)
					: entry.installed
						? entry.version
						: null
			],
			['Latest', plugin ? (latest?.version ?? 'No release') : null],
			[
				'Runs in',
				entry.type &&
					(entry.type === 'host' ? 'Host' : 'Guest') +
						(latest?.targets.length ? `, ${targetsLabel(latest.targets)}` : '')
			],
			['Execution', entry.loaded?.execution.replace(/^./, (c) => c.toUpperCase())],
			['Plugin API', entry.loaded?.api],
			['Authors', plugin?.authors.join(', ')],
			['License', plugin?.license],
			['Registry', plugin && `${plugin.registry}${plugin.official ? '' : ', community plugin'}`],
			['Keywords', plugin?.keywords.join(', ')]
		];
		return all.filter((f): f is [string, string] => !!f[1]);
	});

	const FOCUS = 'focus-visible:outline-2 focus-visible:outline-[var(--color-accent)]';
	const BUTTON = `inline-flex h-8 items-center gap-1.5 rounded-lg px-3 text-[13px] font-medium transition-colors disabled:opacity-50 ${FOCUS}`;
	const PRIMARY = `${BUTTON} bg-[var(--color-accent)] text-white hover:bg-[var(--color-accent-hover)]`;
	const PLAIN = `${BUTTON} border border-[var(--color-border)] hover:bg-[var(--color-bg-tertiary)] [&_svg]:text-[var(--color-text-secondary)]`;
	const DANGER = `${BUTTON} bg-red-500/20 text-red-300 hover:bg-red-500/30`;
	const LINK = `rounded text-[#8b9cfc] transition-colors hover:text-[#a9b6fd] ${FOCUS}`;
	const DIM = 'text-[var(--color-text-secondary)]';
</script>

<div class="flex flex-col text-[13px] leading-5 text-[var(--color-text-primary)]">
	<a
		href={listHref}
		data-sveltekit-replacestate
		class="back mb-3 h-8 items-center gap-1.5 self-start rounded font-medium {DIM} hover:text-[var(--color-text-primary)] {FOCUS}"
	>
		<ArrowLeftIcon size={15} />Plugins
	</a>

	<div class="flex items-center gap-3">
		<PluginTile kind={entry.kind} large />
		<div class="min-w-0">
			<h2 class="heading-2 break-words">{entry.name}</h2>
			<p class={DIM}>{entry.kindLabel}</p>
		</div>
	</div>
	{#if entry.description}
		<p class="mt-3.5 text-[#c9cbd1]">{entry.description}</p>
	{/if}

	{#if operation}
		<div class="mt-4 flex flex-col gap-1.5" role="status">
			{#each operation.view.steps as step, i (i)}
				<div class="flex gap-2.5">
					<span class="min-w-0 break-words {step.state === 'done' ? DIM : ''}">
						{step.state === 'running' ? statusLine(operation.op.kind, operation.view) : step.name}
					</span>
					<span class="ml-auto shrink-0 {step.state === 'failed' ? 'text-red-300' : DIM}">
						{STEP[step.state]}
					</span>
				</div>
			{:else}
				{#if running}<span>{statusLine(operation.op.kind, operation.view)}</span>{/if}
			{/each}
			{#if running}<ProgressTrack percent={percentOf(operation.view.progress)} />{/if}
			{#if failed}
				<p class="break-words text-red-300">{failureLine(operation.op.kind, operation.view)}</p>
			{/if}
		</div>
		{#if operation.view.log.length > 0}
			<details class="mt-2.5">
				<summary class="rounded {DIM} hover:text-[var(--color-text-primary)] {FOCUS}">
					Build output
				</summary>
				<pre
					class="mt-2 max-h-64 overflow-auto rounded-lg bg-[var(--color-bg-secondary)] p-3 text-xs {DIM}">{operation.view.log.join(
						'\n'
					)}</pre>
			</details>
		{/if}
		{#if failed}
			<div class="mt-4 flex flex-wrap gap-2">
				{#if operation.retry}
					<button type="button" class={PLAIN} disabled={sending} onclick={onretry}>
						<RotateCwIcon size={14} />Retry
					</button>
				{/if}
				<button type="button" class={PLAIN} onclick={ondismiss}>Dismiss</button>
			</div>
		{/if}
	{:else if canManage && asking}
		<div class="mt-4 rounded-[10px] bg-[var(--color-bg-secondary)] p-3.5">
			<p>Remove {entry.name} from this daemon?</p>
			<div class="mt-3 flex gap-2">
				<button
					type="button"
					class={DANGER}
					disabled={sending}
					onclick={() => {
						asking = false;
						onremove();
					}}>Remove</button
				>
				<button type="button" class={PLAIN} onclick={() => (asking = false)}>Cancel</button>
			</div>
		</div>
	{:else if canManage && (entry.installed || plan)}
		<div class="mt-4 flex flex-wrap gap-2">
			{#if plan?.request}
				<button type="button" class={PRIMARY} disabled={sending} onclick={oninstall}>
					<DownloadIcon size={14} />Install
				</button>
			{/if}
			{#if entry.updatable && latest}
				<button type="button" class={PRIMARY} disabled={sending} onclick={onupdate}>
					<ArrowUpIcon size={14} />Update to {latest.version}
				</button>
			{/if}
			{#if plugin}
				<button type="button" class={PLAIN} disabled={!detail} onclick={onoptions}>
					<SlidersHorizontalIcon size={14} />{entry.installed
						? 'Change version'
						: plan?.request
							? 'Options'
							: 'Install options'}
				</button>
			{/if}
			{#if entry.installed}
				<button type="button" class={PLAIN} disabled={sending} onclick={() => (asking = true)}>
					<Trash2Icon size={14} />Remove
				</button>
			{/if}
		</div>
	{/if}
	{#if plan?.note && !operation}
		<p class="mt-2.5 {plan.warning ? 'text-amber-300' : DIM}">{plan.note}</p>
	{/if}

	<dl class="mt-5 grid grid-cols-[92px_minmax(0,1fr)] gap-x-3 gap-y-2.5">
		{#each facts as [label, value] (label)}
			<dt class={DIM}>{label}</dt>
			<dd class="break-words">{value}</dd>
		{/each}
		{#if plugin}
			<dt class={DIM}>Repository</dt>
			<dd class="break-words">
				<a
					href="https://github.com/{plugin.repository}"
					target="_blank"
					rel="noopener noreferrer"
					class={LINK}>{plugin.repository}</a
				>
			</dd>
		{/if}
		{#if homepage}
			<dt class={DIM}>Homepage</dt>
			<dd class="break-words">
				<a href={homepage} target="_blank" rel="noopener noreferrer" class={LINK}>{homepage}</a>
			</dd>
		{/if}
	</dl>

	{#if latest?.capabilities}
		<div class="mt-7"><Access capabilities={latest.capabilities} /></div>
	{/if}

	{#if detailError}
		<p class="mt-7 text-red-300">{detailError}</p>
	{:else if detail}
		{#if detail.requires.length > 0}
			<h3 class="heading-3 mt-7">Requires</h3>
			<ul class="mt-2 flex flex-col gap-2">
				{#each detail.requires as dep (dep.name)}
					{@const href = hrefOf(dep.name)}
					<li class="flex flex-wrap gap-x-2.5">
						{#if href}
							<a {href} data-sveltekit-replacestate data-sveltekit-reset="false" class={LINK}
								>{dep.name}</a
							>
						{:else}
							<span>{dep.name}</span>
						{/if}
						<span class={DIM}>{dep.version.replace('>=', '≥ ')}</span>
						<span class="ml-auto {dep.unmet ? 'text-amber-300' : DIM}"
							>{dep.unmet ?? 'Installed'}</span
						>
					</li>
				{/each}
			</ul>
		{/if}
		{#if detail.releases.length > 0}
			<h3 class="heading-3 mt-7">Releases</h3>
			<ul class="mt-2 flex flex-col gap-2">
				{#each detail.releases as r (r.version)}
					{@const isInstalled = plugin?.installed?.version === r.version}
					<li>
						<div class="flex gap-2.5">
							<span class={r.yanked === null ? '' : 'line-through'}>{shortVersion(r.version)}</span>
							<span class="min-w-0 {DIM}">
								{[
									targetsLabel(r.targets),
									`API ${r.api}`,
									r.runtime === 'native' ? '' : RUNTIME[r.runtime],
									r.provenance === 'none' ? 'unverified build' : 'verified build'
								]
									.filter(Boolean)
									.join(', ')}
							</span>
							<span
								class="ml-auto shrink-0 {!isInstalled && (r.yanked !== null || !r.compatible)
									? 'text-amber-300'
									: DIM}"
							>
								{isInstalled
									? 'Installed'
									: r.yanked !== null
										? 'Yanked'
										: r.compatible
											? ''
											: 'Incompatible'}
							</span>
						</div>
						{#if r.yanked}<p class="text-xs {DIM}">{r.yanked}</p>{/if}
					</li>
				{/each}
			</ul>
		{/if}
	{/if}
</div>

<style>
	/* Shown by the page where the details take the list's place. */
	.back {
		display: var(--details-back, none);
	}
</style>
