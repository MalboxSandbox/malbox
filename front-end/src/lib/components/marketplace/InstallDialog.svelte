<script lang="ts">
	import { installPlugin } from '#lib/api/marketplace.ts';
	import { isApiError } from '#lib/api/errors.ts';
	import { toasts } from '#lib/stores/toasts.svelte.ts';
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
		onstarted: (op: PluginOperation) => void;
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
	let pre = $state(false);
	let ignoreApi = $state(false);
	let force = $state(false);

	let busy = $state(false);
	let fieldErrors = $state<Record<string, string[]>>({});

	const STRATEGIES: { id: InstallStrategy; label: string }[] = [
		{ id: 'auto', label: 'Prebuilt if available' },
		{ id: 'prebuilt', label: 'Prebuilt only' },
		{ id: 'source', label: 'Build from source' }
	];
	const SELECTORS: { id: Selector; label: string; placeholder: string }[] = [
		{ id: 'release', label: 'Release', placeholder: 'Latest when empty, e.g. 1.2.0' },
		{ id: 'branch', label: 'Branch', placeholder: 'main' },
		{ id: 'rev', label: 'Commit', placeholder: '40 hex digits' }
	];
	const FIELDS = ['plugin', 'release', 'branch', 'rev', 'path', 'strategy'];

	/** The release an install picks by default: the latest one this daemon supports. */
	function defaultRelease(detail: MarketplacePluginDetail): string {
		const latest = detail.plugin.latest;
		if (latest && latest.compatible && !latest.yanked) return latest.version;
		return (
			detail.releases.find((r) => r.compatible && !r.yanked)?.version ??
			detail.releases.find((r) => !r.yanked)?.version ??
			''
		);
	}

	/** Whether a registry plugin has a release to pick; without one it installs from a branch or commit. */
	const hasReleases = $derived(!!plugin?.releases.some((r) => r.yanked === null));
	const selected = $derived<MarketplaceRelease | null>(
		selector === 'release' ? (plugin?.releases.find((r) => r.version === release) ?? null) : null
	);
	/** Prebuilt strategies are off for a release without a fitting archive and for branch/commit builds. */
	const prebuiltDisabled = $derived(
		selector !== 'release' || (!!selected && !selected.installable)
	);
	/** A branch or commit needs a value; an empty release means the latest, except for a registry plugin. */
	const incomplete = $derived(
		selector === 'release' ? plugin !== null && !release : !selectorValue.trim()
	);
	const buildsFromSource = $derived(
		strategy === 'source' || (strategy === 'auto' && !!selected && !selected.installable)
	);
	const otherErrors = $derived(
		Object.entries(fieldErrors).filter(
			([field]) => !FIELDS.includes(field) || (plugin !== null && field === 'plugin')
		)
	);

	$effect(() => {
		if (prebuiltDisabled && strategy !== 'source') strategy = 'source';
	});

	function reset() {
		release = plugin ? defaultRelease(plugin) : '';
		specifier = '';
		subdir = '';
		selector = plugin && !hasReleases ? 'branch' : 'release';
		selectorValue = '';
		strategy = 'auto';
		pre = false;
		ignoreApi = false;
		force = plugin?.plugin.installed != null;
		fieldErrors = {};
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
		const flags = { strategy, pre, ignore_api: ignoreApi, force };
		const value = selector === 'release' && plugin ? release : selectorValue.trim();
		const ref = value ? { [selector]: value } : {};
		if (plugin) {
			return {
				plugin: plugin.plugin.name,
				registry: plugin.plugin.registry,
				...ref,
				...flags
			};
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
		if (busy) return;
		busy = true;
		fieldErrors = {};
		try {
			const op = await installPlugin(fetch, request());
			dialogEl?.close();
			onstarted(op);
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

	const INPUT =
		'w-full rounded-lg bg-[var(--color-bg-card)] px-4 py-2 text-sm text-[var(--color-text-primary)] placeholder:text-[var(--color-text-secondary)] focus:outline-none focus:ring-2 focus:ring-[var(--color-accent)]/30';
	const LABEL = 'mb-1 block text-xs text-[var(--color-text-secondary)]';
</script>

{#snippet errors(field: string)}
	{#if fieldErrors[field]}
		<span class="mt-1 block text-xs text-red-400">{fieldErrors[field].join(', ')}</span>
	{/if}
{/snippet}

<dialog
	bind:this={dialogEl}
	{onclose}
	onclick={handleBackdropClick}
	class="m-auto max-h-[90vh] w-[90vw] max-w-xl rounded-2xl border border-[var(--color-border)] bg-[var(--color-bg-tertiary)] p-0"
>
	<form onsubmit={handleSubmit} class="space-y-5 p-6">
		<div class="flex items-start justify-between gap-4">
			<h2 class="text-lg font-semibold text-[var(--color-text-primary)]">
				{plugin ? `Install ${plugin.plugin.name}` : 'Install from repository'}
			</h2>
			<button
				type="button"
				onclick={() => dialogEl?.close()}
				aria-label="Close"
				class="rounded-lg p-1.5 text-[var(--color-text-secondary)] transition-colors hover:bg-[var(--color-bg-card)] hover:text-[var(--color-text-primary)]"
			>
				<svg class="size-5" viewBox="0 0 20 20" fill="currentColor">
					<path
						d="M6.28 5.22a.75.75 0 00-1.06 1.06L8.94 10l-3.72 3.72a.75.75 0 101.06 1.06L10 11.06l3.72 3.72a.75.75 0 101.06-1.06L11.06 10l3.72-3.72a.75.75 0 00-1.06-1.06L10 8.94 6.28 5.22z"
					/>
				</svg>
			</button>
		</div>

		{#if !plugin}
			<div>
				<label for="install-plugin" class={LABEL}>owner/repo or local path</label>
				<input
					id="install-plugin"
					type="text"
					bind:value={specifier}
					required
					placeholder="owner/repo, owner/repo@1.0.0 or /path/on/daemon"
					class={INPUT}
				/>
				{@render errors('plugin')}
			</div>
			<div>
				<label for="install-path" class={LABEL}>Subdirectory</label>
				<input
					id="install-path"
					type="text"
					bind:value={subdir}
					placeholder="plugins/my-plugin (owner/repo only)"
					class={INPUT}
				/>
				{@render errors('path')}
			</div>
		{/if}

		<div>
			<div class="mb-1 flex gap-4 text-xs text-[var(--color-text-secondary)]">
				{#each SELECTORS as s (s.id)}
					<label class="flex items-center gap-1.5">
						<input
							type="radio"
							name="install-selector"
							value={s.id}
							bind:group={selector}
							disabled={s.id === 'release' && plugin !== null && !hasReleases}
						/>
						{s.label}
					</label>
				{/each}
			</div>
			{#if plugin && selector === 'release'}
				<select aria-label="Release" bind:value={release} class={INPUT}>
					{#each plugin.releases as r (r.version)}
						<option value={r.version} disabled={r.yanked !== null}>
							{r.version} (plugin API {r.api}){r.yanked !== null
								? ' — yanked'
								: !r.compatible
									? ' — incompatible'
									: ''}
						</option>
					{/each}
				</select>
			{:else}
				<input
					type="text"
					aria-label={SELECTORS.find((s) => s.id === selector)?.label}
					bind:value={selectorValue}
					required={selector !== 'release'}
					placeholder={SELECTORS.find((s) => s.id === selector)?.placeholder}
					class={INPUT}
				/>
			{/if}
			{#if plugin && !hasReleases}
				<p class="mt-1 text-xs text-[var(--color-text-secondary)]">
					No releases published yet: install from a branch or commit.
				</p>
			{/if}
			{@render errors('release')}
			{@render errors('branch')}
			{@render errors('rev')}
		</div>

		<div>
			<label for="install-strategy" class={LABEL}>Strategy</label>
			<select id="install-strategy" bind:value={strategy} class={INPUT}>
				{#each STRATEGIES as s (s.id)}
					<option value={s.id} disabled={s.id !== 'source' && prebuiltDisabled}>{s.label}</option>
				{/each}
			</select>
			{@render errors('strategy')}
		</div>

		<div class="space-y-2 text-sm text-[var(--color-text-primary)]">
			<label class="flex items-center gap-2">
				<input type="checkbox" bind:checked={pre} />
				Allow pre-releases
			</label>
			<label class="flex items-center gap-2">
				<input type="checkbox" bind:checked={ignoreApi} />
				Ignore plugin API check
			</label>
			<label class="flex items-center gap-2">
				<input type="checkbox" bind:checked={force} />
				Overwrite existing installation
			</label>
		</div>

		{#if selected?.capabilities}
			{@const caps = selected.capabilities}
			<div class="space-y-1 rounded-lg bg-[var(--color-bg-card)] p-4 text-xs">
				<p class="font-medium text-[var(--color-text-primary)]">Capabilities to be granted</p>
				<ul class="space-y-0.5 text-[var(--color-text-secondary)]">
					<li>Sample access: {caps.sample ? 'yes' : 'no'}</li>
					<li>Network: {caps.egress.length ? caps.egress.join(', ') : 'none'}</li>
					<li>Secrets: {caps.secrets.length ? caps.secrets.join(', ') : 'none'}</li>
					{#if caps.rate.length}
						<li>Rate limits: {caps.rate.join(', ')}</li>
					{/if}
					{#if caps.memory_mb !== null}
						<li>Memory: {caps.memory_mb} MiB</li>
					{/if}
				</ul>
			</div>
		{/if}

		{#if selected?.provenance === 'none'}
			<p class="text-xs text-amber-300">
				This release is an unverified build: nothing ties its archives to the plugin's sources.
			</p>
		{/if}
		{#if buildsFromSource}
			<p class="text-xs text-amber-300">
				Building from source runs the plugin's build on the daemon host.
			</p>
		{/if}

		{#each otherErrors as [field, messages] (field)}
			<p class="text-xs text-red-400">{field}: {messages.join(', ')}</p>
		{/each}

		<div class="flex justify-end gap-3">
			<button
				type="button"
				onclick={() => dialogEl?.close()}
				class="rounded-lg bg-[var(--color-bg-card)] px-4 py-2 text-sm font-medium text-[var(--color-text-primary)] transition-colors hover:opacity-90"
			>
				Cancel
			</button>
			<button
				type="submit"
				disabled={busy || incomplete}
				class="rounded-lg bg-[var(--color-accent)] px-4 py-2 text-sm font-medium text-white transition-colors hover:opacity-90 disabled:opacity-50"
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
