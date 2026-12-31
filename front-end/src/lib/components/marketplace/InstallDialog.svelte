<script lang="ts">
	import { ChevronRightIcon, XIcon } from '@lucide/svelte';
	import { installPlugin } from '#lib/api/marketplace.ts';
	import { isApiError } from '#lib/api/errors.ts';
	import { toasts } from '#lib/stores/toasts.svelte.ts';
	import SelectMenu from '#lib/components/submission/SelectMenu.svelte';
	import Access from './Access.svelte';
	import { DEFAULT_BRANCH, defaultRelease } from '#lib/marketplace/browse.ts';
	import type {
		InstallPluginRequest,
		InstallStrategy,
		MarketplacePluginDetail,
		MarketplaceRelease,
		PluginOperation
	} from '#lib/api/types.ts';

	interface Props {
		open: boolean;
		/** The registry plugin to install; `null` installs from a repository or path. */
		plugin: MarketplacePluginDetail | null;
		onclose: () => void;
		onstarted: (op: PluginOperation, request: InstallPluginRequest) => void;
	}

	let { open, plugin, onclose, onstarted }: Props = $props();

	type Selector = 'release' | 'branch' | 'rev';

	let dialogEl: HTMLDialogElement | undefined = $state();

	// Registry mode
	let release = $state('');
	// Direct mode
	let specifier = $state('');
	let subdir = $state('');
	// Both
	let selector = $state<Selector>('release');
	let selectorValue = $state('');
	let strategy = $state<InstallStrategy>('auto');
	let advanced = $state(false);
	let pre = $state(false);
	let ignoreApi = $state(false);
	let force = $state(false);

	let busy = $state(false);
	let fieldErrors = $state<Record<string, string[]>>({});

	const STRATEGIES: { value: InstallStrategy; label: string }[] = [
		{ value: 'auto', label: 'Prebuilt if available' },
		{ value: 'prebuilt', label: 'Prebuilt only' },
		{ value: 'source', label: 'Build from source' }
	];
	const SELECTORS: { id: Selector; label: string; field: string; placeholder: string }[] = [
		{ id: 'release', label: 'Release', field: 'Version', placeholder: 'Latest' },
		{ id: 'branch', label: 'Branch', field: 'Branch', placeholder: 'main' },
		{ id: 'rev', label: 'Commit', field: 'Commit', placeholder: '40 hex digits' }
	];
	const FIELDS = ['plugin', 'release', 'branch', 'rev', 'path', 'strategy'];

	const releases = $derived(plugin?.releases.filter((r) => r.yanked === null) ?? []);
	const selectors = $derived(
		SELECTORS.filter((s) => s.id !== 'release' || !plugin || releases.length > 0)
	);
	const current = $derived(SELECTORS.find((s) => s.id === selector)!);
	const installed = $derived(plugin?.plugin.installed != null);
	/** A directory on the daemon host is installed as it is: it takes no version or build. */
	const isPath = $derived(!plugin && specifier.trim().startsWith('/'));
	const selected = $derived<MarketplaceRelease | null>(
		selector === 'release' ? (releases.find((r) => r.version === release) ?? null) : null
	);
	/** Prebuilt strategies are off for a release without a fitting archive and for branch/commit builds. */
	const sourceOnly = $derived(selector !== 'release' || (!!selected && !selected.installable));
	const chosenStrategy = $derived<InstallStrategy>(sourceOnly ? 'source' : strategy);
	/** A branch or commit needs a value; an empty release means the latest, except for a registry plugin. */
	const incomplete = $derived(
		(!plugin && !specifier.trim()) ||
			(!isPath && (selector === 'release' ? plugin !== null && !release : !selectorValue.trim()))
	);
	const otherErrors = $derived(
		Object.entries(fieldErrors).filter(
			([field]) => !FIELDS.includes(field) || (plugin !== null && field === 'plugin')
		)
	);

	function reset() {
		release = plugin ? defaultRelease(plugin) : '';
		specifier = '';
		subdir = '';
		pick(plugin && releases.length === 0 ? 'branch' : 'release');
		strategy = 'auto';
		advanced = false;
		pre = false;
		ignoreApi = false;
		force = installed;
		fieldErrors = {};
	}

	function pick(id: Selector) {
		selector = id;
		selectorValue = id === 'branch' && plugin ? DEFAULT_BRANCH : '';
	}

	$effect(() => {
		if (!dialogEl) return;
		if (open && !dialogEl.open) {
			reset();
			dialogEl.showModal();
		} else if (!open && dialogEl.open) {
			dialogEl.close();
		}
	});

	function request(): InstallPluginRequest {
		if (isPath) return { plugin: specifier.trim(), ignore_api: ignoreApi, force };
		const flags = { strategy: chosenStrategy, pre, ignore_api: ignoreApi, force };
		const value = selector === 'release' && plugin ? release : selectorValue.trim();
		const ref = value ? { [selector]: value } : {};
		if (plugin) {
			return { plugin: plugin.plugin.name, registry: plugin.plugin.registry, ...ref, ...flags };
		}
		return {
			plugin: specifier.trim(),
			...(subdir.trim() && { path: subdir.trim() }),
			...ref,
			...flags
		};
	}

	async function handleSubmit(e: SubmitEvent) {
		e.preventDefault();
		if (busy || incomplete) return;
		busy = true;
		fieldErrors = {};
		const req = request();
		try {
			const op = await installPlugin(fetch, req);
			dialogEl?.close();
			onstarted(op, req);
		} catch (err) {
			if (isApiError(err) && err.kind === 'validation' && err.fieldErrors) {
				fieldErrors = err.fieldErrors;
			} else {
				const msg = isApiError(err) ? err.message : 'Install failed.';
				toasts.push({ kind: 'error', message: msg });
			}
		} finally {
			busy = false;
		}
	}

	function handleBackdropClick(e: MouseEvent) {
		if (e.target === dialogEl) dialogEl?.close();
	}

	const FOCUS = 'focus-visible:outline-2 focus-visible:outline-[var(--color-accent)]';
	const INPUT = `h-9 w-full rounded-lg border border-[var(--color-border)] bg-[var(--color-bg-tertiary)] px-3 text-sm text-[var(--color-text-primary)] placeholder:text-[var(--color-text-secondary)] ${FOCUS}`;
	const LABEL = 'heading-label mb-1.5 block';
	const BUTTON = `h-8 rounded-lg px-3 text-[13px] font-medium transition-colors ${FOCUS}`;
	const CHECK = 'size-[15px] accent-[var(--color-accent)] [color-scheme:dark]';
</script>

{#snippet errors(field: string)}
	{#if fieldErrors[field]}
		<span class="mt-1 block text-xs text-red-300">{fieldErrors[field].join(', ')}</span>
	{/if}
{/snippet}

<dialog
	bind:this={dialogEl}
	{onclose}
	onclick={handleBackdropClick}
	aria-labelledby="install-title"
	class="m-auto max-h-[calc(100dvh-3rem)] w-[480px] max-w-[calc(100vw-2rem)] rounded-xl border border-[var(--color-border)] bg-[var(--color-bg-secondary)] p-0 text-[13px] leading-5 text-[var(--color-text-primary)] shadow-lg shadow-black/25"
>
	<form onsubmit={handleSubmit}>
		<div class="flex items-center gap-3 pt-4 pr-3 pb-3 pl-5">
			<h2 id="install-title" class="heading-2 min-w-0 flex-1 break-words">
				{#if !plugin}
					Install from repository
				{:else if installed}
					Change version of {plugin.plugin.name}
				{:else}
					Install {plugin.plugin.name}
				{/if}
			</h2>
			<button
				type="button"
				onclick={() => dialogEl?.close()}
				aria-label="Close"
				class="flex size-7 shrink-0 items-center justify-center rounded-md text-[var(--color-text-secondary)] transition-colors hover:bg-[var(--color-bg-card)] hover:text-[var(--color-text-primary)] {FOCUS}"
			>
				<XIcon size={16} />
			</button>
		</div>

		<div class="flex flex-col gap-4 px-5 pt-1 pb-5">
			{#if !plugin}
				<div>
					<label for="install-plugin" class={LABEL}>Repository or path</label>
					<input
						id="install-plugin"
						type="text"
						bind:value={specifier}
						required
						autocomplete="off"
						placeholder="owner/repo or /path/on/daemon"
						class={INPUT}
					/>
					{@render errors('plugin')}
				</div>
				{#if !isPath}
					<div>
						<label for="install-path" class={LABEL}>Subdirectory</label>
						<input
							id="install-path"
							type="text"
							bind:value={subdir}
							autocomplete="off"
							placeholder="plugins/my-plugin"
							class={INPUT}
						/>
						{@render errors('path')}
					</div>
				{/if}
			{/if}

			{#if !isPath}
				<div>
					<span class={LABEL} id="install-source">Source</span>
					<div
						class="flex gap-0.5 rounded-[9px] bg-[var(--color-bg-primary)] p-[3px]"
						role="group"
						aria-labelledby="install-source"
					>
						{#each selectors as s (s.id)}
							<button
								type="button"
								aria-pressed={selector === s.id}
								onclick={() => pick(s.id)}
								class="h-7 flex-1 rounded-[7px] font-medium transition-colors {FOCUS} {selector ===
								s.id
									? 'bg-[var(--color-tab-active)] text-[var(--color-text-primary)]'
									: 'text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)]'}"
							>
								{s.label}
							</button>
						{/each}
					</div>
				</div>
				<div class="grid grid-cols-2 gap-3 max-sm:grid-cols-1">
					<div class="min-w-0">
						<label for="install-ref" class={LABEL}>{current.field}</label>
						{#if plugin && selector === 'release'}
							<SelectMenu
								label="Version"
								value={release}
								choices={releases.map((r) => ({
									value: r.version,
									label: r.version,
									description: r.compatible ? undefined : `Needs plugin API ${r.api}`
								}))}
								onchange={(v) => (release = v)}
								class="w-full"
							/>
						{:else}
							<input
								id="install-ref"
								type="text"
								bind:value={selectorValue}
								required={selector !== 'release'}
								autocomplete="off"
								placeholder={current.placeholder}
								class={INPUT}
							/>
						{/if}
						{@render errors('release')}
						{@render errors('branch')}
						{@render errors('rev')}
					</div>
					<div class="min-w-0">
						<span class={LABEL}>Build</span>
						<SelectMenu
							label="Build"
							value={chosenStrategy}
							choices={STRATEGIES}
							disabled={sourceOnly}
							onchange={(v) => (strategy = v as InstallStrategy)}
							class="w-full"
						/>
						{@render errors('strategy')}
					</div>
				</div>
			{/if}

			{#if selected && !selected.compatible}
				<p class="text-amber-300">
					Needs plugin API {selected.api}, which this daemon does not support.
				</p>
			{/if}
			{#if selected?.provenance === 'none'}
				<p class="text-amber-300">Unverified build: nothing ties its archives to the sources.</p>
			{/if}
			{#if !isPath && chosenStrategy === 'source'}
				<p class="text-[var(--color-text-secondary)]">The build runs on the daemon host.</p>
			{/if}

			{#if selected?.capabilities}
				<Access capabilities={selected.capabilities} />
			{/if}

			<div>
				<button
					type="button"
					aria-expanded={advanced}
					onclick={() => (advanced = !advanced)}
					class="flex items-center gap-1.5 rounded font-medium text-[var(--color-text-secondary)] transition-colors hover:text-[var(--color-text-primary)] {FOCUS}"
				>
					<ChevronRightIcon
						size={14}
						class="transition-transform {advanced ? 'rotate-90' : ''}"
					/>Advanced
				</button>
				{#if advanced}
					<div class="mt-2 flex flex-col gap-2">
						{#if !isPath}
							<label class="flex items-center gap-2.5">
								<input type="checkbox" bind:checked={pre} class={CHECK} />Allow pre-releases
							</label>
						{/if}
						<label class="flex items-center gap-2.5">
							<input type="checkbox" bind:checked={ignoreApi} class={CHECK} />Ignore plugin API
							check
						</label>
						{#if !installed}
							<label class="flex items-center gap-2.5">
								<input type="checkbox" bind:checked={force} class={CHECK} />Overwrite existing
								installation
							</label>
						{/if}
					</div>
				{/if}
			</div>

			{#each otherErrors as [field, messages] (field)}
				<p class="text-red-300">{field}: {messages.join(', ')}</p>
			{/each}
		</div>

		<div class="flex justify-end gap-2 border-t border-[var(--color-border)] px-5 py-3.5">
			<button
				type="button"
				onclick={() => dialogEl?.close()}
				class="{BUTTON} border border-[var(--color-border)] hover:bg-[var(--color-bg-tertiary)]"
			>
				Cancel
			</button>
			<button
				type="submit"
				disabled={busy || incomplete}
				class="{BUTTON} bg-[var(--color-accent)] text-white hover:bg-[var(--color-accent-hover)] disabled:opacity-50"
			>
				{busy ? 'Starting…' : 'Install'}
			</button>
		</div>
	</form>
</dialog>

<style>
	dialog::backdrop {
		background: rgba(0, 0, 0, 0.6);
	}
</style>
