<script lang="ts">
	import {
		ArrowLeftIcon,
		ChevronRightIcon,
		MonitorIcon,
		PackageOpenIcon,
		PuzzleIcon,
		ScanSearchIcon,
		SearchIcon,
		TagIcon,
		XIcon
	} from '@lucide/svelte';
	import type { GuestPluginInfo, HostPluginInfo, TaskTree } from '#lib/api/types.ts';
	import { loadCatalog, type SubmissionCatalog } from '#lib/submission/catalog.ts';
	import { type MachineTarget, type SubmissionConfig } from '#lib/submission/config.ts';
	import { foundFiles } from '#lib/submission/rules.ts';
	import {
		OPTIONS,
		PRESETS,
		SECTIONS,
		activePreset,
		allPluginOptions,
		changes,
		findOptions,
		pluginOptions,
		setPluginEnabled,
		type Choice,
		type Option,
		type SectionId
	} from '#lib/submission/options.ts';
	import { defaultConfig } from '#lib/submission/config.ts';
	import ArtifactRulesEditor from './ArtifactRulesEditor.svelte';
	import OptionRow from './OptionRow.svelte';
	import SelectMenu from './SelectMenu.svelte';
	import Switch from './Switch.svelte';

	interface Props {
		open: boolean;
		config: SubmissionConfig;
		submitLabel: string;
		disabled?: boolean;
		/** The run being repeated: artifact rules say how many of its files they match. */
		lastRun?: TaskTree | null;
		/** Called on every edit: closing the dialog keeps the options. */
		onchange: (config: SubmissionConfig) => void;
		onsubmit: () => void;
		onclose: () => void;
	}

	let {
		open,
		config,
		submitLabel,
		disabled = false,
		lastRun = null,
		onchange,
		onsubmit,
		onclose
	}: Props = $props();

	const ICONS = {
		environment: MonitorIcon,
		plugins: PuzzleIcon,
		files: PackageOpenIcon,
		analysis: ScanSearchIcon,
		details: TagIcon
	};

	type PluginKind = 'host' | 'guest';
	interface PluginRow {
		kind: PluginKind;
		info: HostPluginInfo | GuestPluginInfo;
		options: Option[];
		edits: number;
		enabled: boolean;
		/** Whether the chosen machine has it; null when no snapshot is chosen. */
		present: boolean | null;
	}

	let dialogEl: HTMLDialogElement | undefined = $state();
	let bodyEl: HTMLDivElement | undefined = $state();
	let catalog = $state.raw<SubmissionCatalog>({ plugins: { host: [], guest: [] }, targets: [] });
	let loaded = $state(false);
	let section = $state<SectionId>('environment');
	let pluginName = $state<string | null>(null);
	let query = $state('');

	$effect(() => {
		if (!dialogEl) return;
		if (open && !dialogEl.open) {
			section = 'environment';
			pluginName = null;
			query = '';
			dialogEl.showModal();
			loadCatalog(fetch).then((c) => {
				catalog = c;
				loaded = true;
			});
		} else if (!open && dialogEl.open) {
			dialogEl.close();
		}
	});

	const runs = $derived(config.detonate !== 'never');
	const edits = $derived(changes(config));
	const editsIn = (id: SectionId) => edits.filter((e) => e.section === id).length;
	const preset = $derived(activePreset(config));
	const presetChoices: Choice[] = PRESETS.map((p) => ({ value: p.id, label: p.label }));

	// ---- machine ----
	const targetKey = (t: MachineTarget) =>
		`${t.platform}/${t.machineId ?? ''}/${t.snapshotId ?? ''}`;
	const targets = $derived(
		config.target && !catalog.targets.some((t) => targetKey(t) === targetKey(config.target!))
			? [...catalog.targets, config.target]
			: catalog.targets
	);
	const targetChoices = $derived<Choice[]>([
		{ value: '', label: 'Automatic' },
		...targets.map((t) => ({
			value: targetKey(t),
			label: t.label,
			group: t.platform === 'windows' ? 'Windows' : 'Linux'
		}))
	]);
	const machineOption: Option = {
		id: 'target',
		section: 'environment',
		label: 'Machine',
		control: { kind: 'select', choices: [] },
		get: (c) => (c.target ? targetKey(c.target) : ''),
		// Another machine has other guest plugins.
		set: (c, value) => ({
			...c,
			target: targets.find((t) => targetKey(t) === value) ?? null,
			excludedGuest: []
		}),
		reset: (c) => ({ ...c, target: null, excludedGuest: [] }),
		changed: (c) => c.target !== null,
		applies: (c) => c.detonate !== 'never',
		text: (c) => c.target?.label ?? 'Automatic'
	};

	const options = $derived([OPTIONS[0], machineOption, ...OPTIONS.slice(1)]);

	/** Rows of a list of options, under their headings. */
	function grouped(list: Option[], name: (o: Option) => string) {
		const groups: { name: string; options: Option[] }[] = [];
		for (const o of list) {
			const last = groups.at(-1);
			if (last && last.name === name(o)) last.options.push(o);
			else groups.push({ name: name(o), options: [o] });
		}
		return groups;
	}

	// ---- plugins ----
	function pluginRow(kind: PluginKind, info: HostPluginInfo | GuestPluginInfo): PluginRow {
		const own = config.target?.snapshotId ? config.target.guestPlugins : null;
		return {
			kind,
			info,
			options: pluginOptions(info.name, info.parameters),
			edits: Object.keys(config.pluginParams[info.name] ?? {}).length,
			enabled: !config[kind === 'host' ? 'excludedHost' : 'excludedGuest'].includes(info.name),
			present: kind === 'host' ? true : own && own.includes(info.name)
		};
	}
	const guestRows = $derived(runs ? catalog.plugins.guest.map((p) => pluginRow('guest', p)) : []);
	const hostRows = $derived(catalog.plugins.host.map((p) => pluginRow('host', p)));
	const guestsOn = $derived(
		(config.target?.guestPlugins ?? []).filter((p) => !config.excludedGuest.includes(p)).length
	);
	const pluginNames = $derived(
		[...catalog.plugins.host, ...catalog.plugins.guest].map((p) => p.name)
	);
	const lastRunFiles = $derived(
		lastRun ? { id: lastRun.task_id, files: foundFiles(lastRun) } : undefined
	);
	const openPlugin = $derived(
		section === 'plugins' && !query.trim()
			? ([...guestRows, ...hostRows].find((r) => r.info.name === pluginName) ?? null)
			: null
	);

	// ---- search ----
	const found = $derived.by(() => {
		const all = [...options, ...allPluginOptions(catalog.plugins)];
		return grouped(
			findOptions(all, query).filter((o) => o.applies(config)),
			(o) => o.plugin ?? SECTIONS.find((s) => s.id === o.section)?.label ?? ''
		);
	});
	const foundPlugins = $derived.by(() => {
		const q = query.trim().toLowerCase();
		return q
			? [...guestRows, ...hostRows].filter((r) => r.info.name.toLowerCase().includes(q))
			: [];
	});

	function show(id: SectionId, plugin: string | null = null) {
		section = id;
		pluginName = plugin;
		query = '';
		bodyEl?.scrollTo({ top: 0 });
	}

	function handleBackdropClick(e: MouseEvent) {
		if (e.target === dialogEl) dialogEl?.close();
	}

	const ICON_BUTTON =
		'flex size-8 shrink-0 items-center justify-center rounded-lg text-[var(--color-text-secondary)] transition-colors hover:bg-[var(--color-bg-card)] hover:text-[var(--color-text-primary)] max-md:size-11';
	const HEADING = 'mt-5 mb-1 text-xs font-medium text-[var(--color-text-secondary)] first:mt-1';
</script>

{#snippet rows(list: Option[])}
	<div class="report-list">
		{#each list as option (option.id)}
			<OptionRow
				{option}
				{config}
				{onchange}
				control={option.id === 'target' ? machineControl : undefined}
			/>
		{/each}
	</div>
{/snippet}

{#snippet machineControl()}
	<SelectMenu
		label="Machine"
		choices={targetChoices}
		value={config.target ? targetKey(config.target) : ''}
		dim={!config.target}
		onchange={(v) => onchange(machineOption.set(config, v))}
	/>
{/snippet}

{#snippet toggle(row: PluginRow)}
	{@const last = row.kind === 'guest' && row.enabled && guestsOn <= 1}
	{#if row.present}
		<Switch
			label={row.info.name}
			checked={row.enabled}
			disabled={last}
			title={last ? 'A run needs a plugin in the machine' : undefined}
			onchange={(on) => onchange(setPluginEnabled(config, row.kind, row.info.name, on))}
		/>
	{/if}
{/snippet}

{#snippet pluginList(list: PluginRow[])}
	<div class="report-list">
		{#each list as row (row.info.name)}
			<div class="flex min-h-14 items-center gap-4 py-2">
				<div class="min-w-0 flex-1">
					<div
						class="truncate text-sm {row.present === false
							? 'text-[var(--color-text-secondary)]'
							: 'text-[var(--color-text-primary)]'}"
					>
						{row.info.name}
					</div>
					{#if row.info.description}
						<div
							class="truncate text-xs text-[var(--color-text-secondary)]"
							title={row.info.description}
						>
							{row.info.description}
						</div>
					{/if}
				</div>
				{#if row.present === false}
					<span class="text-xs font-medium whitespace-nowrap text-[var(--color-text-secondary)]">
						Not on this machine
					</span>
				{:else if row.options.length > 0}
					<button
						type="button"
						aria-label="Settings of {row.info.name}"
						onclick={() => show('plugins', row.info.name)}
						class="flex h-7 items-center gap-1 rounded-md pr-1 pl-2 text-xs font-medium whitespace-nowrap transition-colors hover:bg-[var(--color-bg-card)] hover:text-[var(--color-text-primary)] max-md:h-11
							{row.edits > 0 ? 'text-[var(--color-accent-hover)]' : 'text-[var(--color-text-secondary)]'}"
					>
						{row.edits > 0
							? `${row.edits} changed`
							: `${row.options.length} ${row.options.length === 1 ? 'setting' : 'settings'}`}
						<ChevronRightIcon class="size-3.5" />
					</button>
				{/if}
				{@render toggle(row)}
			</div>
		{/each}
	</div>
{/snippet}

<dialog
	bind:this={dialogEl}
	{onclose}
	onclick={handleBackdropClick}
	aria-labelledby="submission-options-title"
	class="m-auto h-[min(40rem,calc(100dvh-3rem))] w-[calc(100vw-3rem)] max-w-230 overflow-hidden rounded-2xl border border-[var(--color-border)] bg-[var(--color-bg-secondary)] p-0 text-[var(--color-text-primary)] shadow-lg shadow-black/25 max-md:h-dvh max-md:max-h-none max-md:w-screen max-md:max-w-none max-md:rounded-none max-md:border-0"
>
	<div class="flex h-full flex-col">
		<header
			class="flex h-15 shrink-0 items-center gap-2 border-b border-[var(--color-border)] pr-3.5 pl-6 max-md:pl-4"
		>
			<h2 id="submission-options-title" class="flex-1 text-base font-semibold">Options</h2>
			<SelectMenu
				label="Preset"
				choices={presetChoices}
				value={preset?.id ?? ''}
				placeholder="Custom"
				onchange={(id) => onchange(PRESETS.find((p) => p.id === id)?.config ?? defaultConfig())}
				class="w-36"
			/>
			<button
				type="button"
				aria-label="Close"
				onclick={() => dialogEl?.close()}
				class={ICON_BUTTON}
			>
				<XIcon class="size-4" />
			</button>
		</header>

		<div class="flex min-h-0 flex-1 max-md:flex-col">
			<nav
				aria-label="Option groups"
				class="flex w-56 shrink-0 flex-col gap-3 border-r border-[var(--color-border)] p-3 max-md:w-full max-md:border-r-0 max-md:border-b"
			>
				<label
					class="flex h-9 shrink-0 items-center gap-2 rounded-lg border border-[var(--color-border)] bg-[var(--color-bg-tertiary)] px-2.5 text-[var(--color-text-secondary)] focus-within:border-[var(--color-accent)] focus-within:ring-1 focus-within:ring-[var(--color-accent)] max-md:h-11"
				>
					<SearchIcon class="size-3.5 shrink-0" />
					<input
						type="text"
						aria-label="Find an option"
						placeholder="Find an option"
						bind:value={query}
						class="min-w-0 flex-1 bg-transparent text-sm text-[var(--color-text-primary)] placeholder:text-[var(--color-text-secondary)] focus:outline-none"
					/>
				</label>
				<div class="tabs flex flex-col gap-0.5 max-md:flex-row max-md:overflow-x-auto">
					{#each SECTIONS as s (s.id)}
						{@const SectionIcon = ICONS[s.id]}
						{@const active = !query.trim() && section === s.id}
						{@const count = editsIn(s.id)}
						<button
							type="button"
							aria-current={active ? 'page' : undefined}
							onclick={() => show(s.id)}
							class="flex h-9 shrink-0 items-center gap-2.5 rounded-lg px-2.5 text-left text-sm font-medium whitespace-nowrap transition-colors max-md:h-11
								{active
								? 'bg-[var(--color-bg-card)] text-[var(--color-text-primary)]'
								: 'text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)]'}"
						>
							<SectionIcon class="size-4 shrink-0" />
							<span class="md:flex-1">{s.label}</span>
							{#if count > 0}
								<span class="text-xs text-[var(--color-accent-hover)]">{count}</span>
							{/if}
						</button>
					{/each}
				</div>
			</nav>

			<div bind:this={bodyEl} class="body min-w-0 flex-1 overflow-y-auto px-6 py-5 max-md:p-4">
				{#if query.trim()}
					{#if foundPlugins.length > 0}
						<h4 class={HEADING}>Plugins</h4>
						{@render pluginList(foundPlugins)}
					{/if}
					{#each found as group (group.name)}
						<h4 class={HEADING}>{group.name}</h4>
						{@render rows(group.options)}
					{:else}
						{#if foundPlugins.length === 0}
							<p class="py-6 text-center text-sm text-[var(--color-text-secondary)]">
								No matching option
							</p>
						{/if}
					{/each}
				{:else if openPlugin}
					<div class="mb-2 flex items-center gap-2">
						<button
							type="button"
							aria-label="Back to plugins"
							onclick={() => show('plugins')}
							class="{ICON_BUTTON} -ml-2"
						>
							<ArrowLeftIcon class="size-4" />
						</button>
						<h3 class="min-w-0 flex-1 truncate text-lg font-semibold">{openPlugin.info.name}</h3>
						{@render toggle(openPlugin)}
					</div>
					{@render rows(openPlugin.options)}
				{:else if section === 'plugins'}
					<h3 class="mb-2 text-lg font-semibold">Plugins</h3>
					{#if guestRows.length > 0}
						<h4 class="{HEADING} flex justify-between gap-4">
							In the machine
							{#if !config.target?.snapshotId}
								<span>Pick a machine to turn these off</span>
							{/if}
						</h4>
						{@render pluginList(guestRows)}
					{/if}
					{#if hostRows.length > 0}
						<h4 class={HEADING}>On the host</h4>
						{@render pluginList(hostRows)}
					{/if}
					{#if loaded && guestRows.length + hostRows.length === 0}
						<p class="py-6 text-center text-sm text-[var(--color-text-secondary)]">
							No plugins installed
						</p>
					{/if}
				{:else}
					<h3 class="mb-2 text-lg font-semibold">
						{SECTIONS.find((s) => s.id === section)?.label}
					</h3>
					{#if section === 'files'}
						<ArtifactRulesEditor
							{config}
							{runs}
							plugins={pluginNames}
							run={lastRunFiles}
							{onchange}
						/>
						<h4 class={HEADING}>Settings</h4>
					{/if}
					{#each grouped( options.filter((o) => o.section === section && o.applies(config)), (o) => o.group ?? '' ) as group (group.name)}
						{#if group.name}<h4 class={HEADING}>{group.name}</h4>{/if}
						{@render rows(group.options)}
					{/each}
				{/if}
			</div>
		</div>

		<footer
			class="flex h-17 shrink-0 items-center gap-2 border-t border-[var(--color-border)] px-6 max-md:px-4"
		>
			{#if edits.length > 0}
				<span class="text-xs font-medium text-[var(--color-text-secondary)]">
					{edits.length === 1 ? '1 change' : `${edits.length} changes`}
				</span>
				<button
					type="button"
					onclick={() => onchange(defaultConfig())}
					class="h-10 rounded-lg px-3 text-sm font-medium text-[var(--color-text-secondary)] transition-colors hover:text-[var(--color-text-primary)]"
				>
					Reset
				</button>
			{/if}
			<button
				type="button"
				{disabled}
				onclick={() => {
					dialogEl?.close();
					onsubmit();
				}}
				class="ml-auto h-10 rounded-lg bg-[var(--color-accent)] px-6 text-sm font-medium text-white transition-colors hover:bg-[var(--color-accent-hover)] disabled:opacity-50 max-md:h-11"
			>
				{submitLabel}
			</button>
		</footer>
	</div>
</dialog>

<style>
	dialog::backdrop {
		background: rgba(0, 0, 0, 0.6);
	}
	.body {
		scrollbar-width: thin;
		scrollbar-color: var(--color-border) transparent;
	}
	.tabs {
		scrollbar-width: none;
	}
</style>
