<script lang="ts">
	import CodeMirrorEditor from '#lib/components/CodeMirrorEditor.svelte';
	import {
		deleteIdentifySource,
		getIdentifySource,
		putIdentifySource,
		validateIdentifyDraft
	} from '#lib/api/identify.ts';
	import { isApiError } from '#lib/api/errors.ts';
	import { identifyFailure } from '#lib/identify/errors.ts';
	import { toasts } from '#lib/stores/toasts.svelte.ts';
	import type {
		IdentifyOrigin,
		IdentifySourceFile,
		IdentifySourceKind,
		IdentifyUserConfig
	} from '#lib/api/types.ts';
	import { SOURCE_NAME, type IdentifyDraftState } from '#lib/identify/draft.svelte.ts';
	import { cardClass, dangerButton, primaryButton, secondaryButton } from '#lib/identify/styles.ts';

	interface Props {
		kind: IdentifySourceKind;
		files: IdentifySourceFile[];
		draft: IdentifyDraftState;
		config: IdentifyUserConfig;
		configEtag: string | null;
		onsaved: () => Promise<void>;
	}

	let { kind, files, draft, config, configEtag, onsaved }: Props = $props();

	const TEMPLATES: Record<IdentifySourceKind, string> = {
		rules: `rule my_type {\n    meta:\n        type = "archive/my-type"\n        score = 1\n    strings:\n        $magic = "MAGIC"\n    condition:\n        $magic at 0\n}\n`,
		magic: `# offset  type    test     message\n0         string  MAGIC    custom: archive/my-type\n`
	};

	let selected = $state<{ name: string; origin: IdentifyOrigin } | null>(null);
	/** The selected file as stored on the server; null for a new, unsaved file. */
	let loaded = $state<{ content: string; etag: string } | null>(null);
	let errors = $state<Record<string, string[]>>({});
	let stale = $state(false);
	let busy = $state(false);

	const drafts = $derived(draft.files(kind));
	const unsavedNames = $derived(
		Object.keys(drafts).filter(
			(n) => drafts[n] !== null && !files.some((f) => f.origin === 'user' && f.name === n)
		)
	);
	const userFiles = $derived(files.filter((f) => f.origin === 'user'));
	const stockFiles = $derived(files.filter((f) => f.origin === 'stock'));
	const selectedFile = $derived(
		selected ? files.find((f) => f.name === selected?.name && f.origin === selected?.origin) : null
	);
	const readonly = $derived(selected?.origin === 'stock');
	const value = $derived.by(() => {
		if (!selected) return '';
		const pending = selected.origin === 'user' ? drafts[selected.name] : undefined;
		return pending ?? loaded?.content ?? '';
	});
	const disabled = $derived(new Set((draft.config ?? config).disabled_stock_rules.map((n) => n)));

	function fail(err: unknown, fallback: string) {
		if (isApiError(err) && err.status === 412) stale = true;
		errors = identifyFailure(err, fallback) ?? {};
	}

	async function select(name: string, origin: IdentifyOrigin) {
		selected = { name, origin };
		loaded = null;
		errors = {};
		stale = false;
		if (origin === 'user' && unsavedNames.includes(name)) return;
		try {
			const src = await getIdentifySource(fetch, kind, name, origin);
			if (selected?.name === name && selected.origin === origin) {
				loaded = { content: src.content, etag: src.etag };
			}
		} catch (err) {
			fail(err, 'Could not load the file.');
		}
	}

	function onchange(next: string) {
		if (!selected || readonly) return;
		if (loaded && next === loaded.content) draft.clearSource(kind, selected.name);
		else draft.setSource(kind, selected.name, next);
	}

	function createFile() {
		const ext = kind === 'rules' ? '.yar' : '.magic';
		const name = prompt(`New ${kind === 'rules' ? 'rule' : 'magic'} file name (ending in ${ext})`);
		if (!name) return;
		if (!SOURCE_NAME[kind].test(name)) {
			toasts.push({
				kind: 'error',
				message: 'Use lowercase letters, digits, - or _ (max 64) and the file extension.'
			});
			return;
		}
		if (files.some((f) => f.origin === 'user' && f.name === name) || name in drafts) {
			toasts.push({ kind: 'error', message: `${name} already exists.` });
			return;
		}
		draft.setSource(kind, name, TEMPLATES[kind]);
		selected = { name, origin: 'user' };
		loaded = null;
		errors = {};
		stale = false;
	}

	async function validate() {
		errors = {};
		try {
			await validateIdentifyDraft(fetch, draft.toDraft());
			toasts.push({ kind: 'success', message: 'All unsaved changes compile.' });
		} catch (err) {
			fail(err, 'Validation failed.');
		}
	}

	async function save() {
		if (!selected || readonly || busy) return;
		const { name } = selected;
		const content = value;
		busy = true;
		errors = {};
		try {
			const etag = loaded?.etag ?? null;
			const res = await draft.save(() => putIdentifySource(fetch, kind, name, content, etag));
			draft.clearSource(kind, name);
			loaded = { content, etag: res.etag };
			toasts.push({ kind: 'success', message: `${name} saved (generation ${res.generation}).` });
			await onsaved();
		} catch (err) {
			fail(err, 'Save failed.');
		} finally {
			busy = false;
		}
	}

	async function remove() {
		if (!selected || readonly || busy) return;
		const { name } = selected;
		if (!confirm(`Delete ${name}?`)) return;
		if (!loaded) {
			draft.clearSource(kind, name);
			selected = null;
			return;
		}
		busy = true;
		errors = {};
		try {
			const etag = loaded.etag;
			await draft.save(() => deleteIdentifySource(fetch, kind, name, etag));
			draft.clearSource(kind, name);
			selected = null;
			loaded = null;
			toasts.push({ kind: 'success', message: `${name} deleted.` });
			await onsaved();
		} catch (err) {
			fail(err, 'Delete failed.');
		} finally {
			busy = false;
		}
	}

	async function reload() {
		if (!selected) return;
		draft.clearSource(kind, selected.name);
		await select(selected.name, selected.origin);
	}

	function toggleStockRule(name: string, enabled: boolean) {
		const working = draft.editConfig(config);
		working.disabled_stock_rules = enabled
			? working.disabled_stock_rules.filter((n) => n !== name)
			: [...working.disabled_stock_rules, name];
	}

	async function saveConfig() {
		if (!draft.config || busy) return;
		busy = true;
		errors = {};
		try {
			const generation = await draft.saveConfig(configEtag);
			toasts.push({ kind: 'success', message: `identify.toml saved (generation ${generation}).` });
			await onsaved();
		} catch (err) {
			fail(err, 'Save failed.');
		} finally {
			busy = false;
		}
	}
</script>

<div class="grid grid-cols-1 gap-6 lg:grid-cols-[260px_1fr]">
	<div class="{cardClass} space-y-4">
		<div class="flex items-center justify-between">
			<h2 class="text-sm font-semibold text-[var(--color-text-primary)]">
				{kind === 'rules' ? 'Rule files' : 'Magic files'}
			</h2>
			<button class={secondaryButton} onclick={createFile}>New</button>
		</div>
		<ul class="space-y-1 text-sm">
			{#each userFiles as f (f.name)}
				<li>
					<button
						class="flex w-full items-center justify-between rounded-lg px-2 py-1.5 text-left transition-colors hover:bg-[var(--color-bg-tertiary)] {selected?.name ===
							f.name && selected.origin === 'user'
							? 'bg-[var(--color-bg-tertiary)] text-[var(--color-text-primary)]'
							: 'text-[var(--color-text-secondary)]'}"
						onclick={() => select(f.name, 'user')}
					>
						<span class="truncate font-mono">{f.name}</span>
						{#if f.name in drafts}<span class="text-xs text-amber-400">edited</span>{/if}
					</button>
				</li>
			{/each}
			{#each unsavedNames as name (name)}
				<li>
					<button
						class="flex w-full items-center justify-between rounded-lg px-2 py-1.5 text-left transition-colors hover:bg-[var(--color-bg-tertiary)] {selected?.name ===
						name
							? 'bg-[var(--color-bg-tertiary)] text-[var(--color-text-primary)]'
							: 'text-[var(--color-text-secondary)]'}"
						onclick={() => select(name, 'user')}
					>
						<span class="truncate font-mono">{name}</span>
						<span class="text-xs text-amber-400">unsaved</span>
					</button>
				</li>
			{/each}
			{#if userFiles.length === 0 && unsavedNames.length === 0}
				<li class="px-2 text-xs text-[var(--color-text-secondary)]">No user files yet.</li>
			{/if}
		</ul>
		<div class="border-t border-[var(--color-border)] pt-3">
			<div class="mb-1 text-xs text-[var(--color-text-secondary)]">Stock (read-only)</div>
			<ul class="space-y-1 text-sm">
				{#each stockFiles as f (f.name)}
					<li>
						<button
							class="w-full rounded-lg px-2 py-1.5 text-left font-mono transition-colors hover:bg-[var(--color-bg-tertiary)] {selected?.name ===
								f.name && selected.origin === 'stock'
								? 'bg-[var(--color-bg-tertiary)] text-[var(--color-text-primary)]'
								: 'text-[var(--color-text-secondary)]'}"
							onclick={() => select(f.name, 'stock')}
						>
							{f.name}
						</button>
					</li>
				{/each}
			</ul>
		</div>
	</div>

	<div class="{cardClass} min-w-0 space-y-4">
		{#if !selected}
			<p class="py-12 text-center text-sm text-[var(--color-text-secondary)]">
				Select a file or create a new one.
			</p>
		{:else}
			<div class="flex flex-wrap items-center justify-between gap-3">
				<div class="font-mono text-sm text-[var(--color-text-primary)]">
					{selected.origin === 'stock' ? 'stock' : kind}/{selected.name}
				</div>
				<div class="flex flex-wrap gap-2">
					{#if stale}
						<button class={secondaryButton} onclick={reload}>Reload</button>
					{/if}
					<button class={secondaryButton} onclick={validate} disabled={!draft.dirty}
						>Validate</button
					>
					{#if !readonly}
						<button class={primaryButton} onclick={save} disabled={busy}>Save</button>
						<button class={dangerButton} onclick={remove} disabled={busy}>Delete</button>
					{/if}
				</div>
			</div>

			{#key `${selected.origin}:${selected.name}:${loaded?.etag ?? ''}`}
				<CodeMirrorEditor
					{value}
					language={kind === 'rules' ? 'yara' : ''}
					{readonly}
					lineWrapping
					maxHeight="32rem"
					{onchange}
				/>
			{/key}

			{#if Object.keys(errors).length > 0}
				<div class="space-y-2 rounded-xl border border-red-400/40 bg-red-400/10 p-3">
					{#each Object.entries(errors) as [source, messages] (source)}
						<div>
							<div class="font-mono text-xs font-medium text-red-300">{source}</div>
							{#each messages as message, i (i)}
								<pre
									class="mt-1 whitespace-pre-wrap break-all font-mono text-xs text-red-200">{message}</pre>
							{/each}
						</div>
					{/each}
				</div>
			{/if}

			{#if kind === 'rules' && selectedFile && selectedFile.rules.length > 0}
				<div class="space-y-2">
					<div class="flex items-center justify-between">
						<h3 class="text-sm font-semibold text-[var(--color-text-primary)]">Rules</h3>
						{#if readonly && draft.config}
							<button class={primaryButton} onclick={saveConfig} disabled={busy}>
								Save identify.toml
							</button>
						{/if}
					</div>
					<div class="overflow-hidden rounded-lg border border-[var(--color-border)] text-xs">
						<div
							class="grid grid-cols-[1fr_1fr_60px_1fr_70px] gap-3 border-b border-[var(--color-border)] bg-[var(--color-bg-tertiary)] px-3 py-2 font-medium text-[var(--color-text-secondary)]"
						>
							<div>Rule</div>
							<div>Type</div>
							<div>Score</div>
							<div>Applies to</div>
							<div>{readonly ? 'Enabled' : ''}</div>
						</div>
						{#each selectedFile.rules as rule (rule.name)}
							<div
								class="grid grid-cols-[1fr_1fr_60px_1fr_70px] items-center gap-3 border-b border-[var(--color-border)] px-3 py-1.5 last:border-b-0"
							>
								<div class="truncate font-mono text-[var(--color-text-primary)]">
									{rule.name}{rule.private ? ' (private)' : ''}
								</div>
								<div class="truncate font-mono text-[var(--color-text-secondary)]">
									{rule.artifact_type ?? '—'}
								</div>
								<div class="text-[var(--color-text-secondary)]">{rule.score}</div>
								<div class="truncate font-mono text-[var(--color-text-secondary)]">
									{rule.applies_to ?? '—'}
								</div>
								<div>
									{#if readonly && rule.artifact_type}
										<input
											type="checkbox"
											checked={!disabled.has(rule.name)}
											onchange={(e) =>
												toggleStockRule(rule.name, (e.currentTarget as HTMLInputElement).checked)}
										/>
									{/if}
								</div>
							</div>
						{/each}
					</div>
				</div>
			{/if}
		{/if}
	</div>
</div>
